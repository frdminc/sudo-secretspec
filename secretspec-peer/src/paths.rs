//! Local paths for replicas, identities, and user provider claims.

use crate::error::{Error, Result};
use std::path::PathBuf;

/// Validate a plain store identifier (`[A-Za-z0-9_-]{1,64}`).
/// Rejects path separators, `..`, NUL, whitespace, and other non-identifier characters.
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

/// User `providers.d` directory used by SecretSpec on Unix.
pub fn user_providers_d() -> Result<PathBuf> {
    Ok(config_home()?.join("secretspec/providers.d"))
}

pub fn claim_path() -> Result<PathBuf> {
    Ok(user_providers_d()?.join("peer.secretspec.json"))
}

pub fn ensure_dir_private(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_store_id_accepts_plain_identifiers_and_rejects_paths() {
        assert!(validate_store_id("plektra").is_ok());
        assert!(validate_store_id("team_store-01").is_ok());
        assert!(validate_store_id(&"a".repeat(64)).is_ok());

        for bad in [
            "",
            "../evil",
            "..",
            ".",
            "a/b",
            "a\\b",
            "store.name",
            "store name",
            "store\0id",
            &"a".repeat(65),
        ] {
            assert!(validate_store_id(bad).is_err(), "should reject {bad:?}");
            assert!(store_dir(bad).is_err(), "store_dir should reject {bad:?}");
        }
    }
}
