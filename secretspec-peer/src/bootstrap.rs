//! Relay-side store metadata so joiners can verify the genesis author.
//! Also CI replica bootstrap from a minted identity + relay (no join/approve).

use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, DevicePublic};
use crate::identity_store::{CI_IDENTITY_ENV, CI_RELAY_ENV};
use crate::replica::Replica;
use crate::sync::RelayUri;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoreBootstrap {
    pub format: u8,
    pub store_id: String,
    pub genesis_key_id: String,
    pub genesis_age_recipient: String,
    pub genesis_verifying_key_hex: String,
}

impl StoreBootstrap {
    pub fn from_admin(store_id: &str, admin: &DevicePublic) -> Self {
        Self {
            format: 0,
            store_id: store_id.to_string(),
            genesis_key_id: admin.key_id.clone(),
            genesis_age_recipient: admin.age_recipient.clone(),
            genesis_verifying_key_hex: hex::encode(admin.verifying_key),
        }
    }

    pub fn genesis_public(&self) -> Result<DevicePublic> {
        let bytes = hex::decode(&self.genesis_verifying_key_hex)
            .map_err(|e| Error::crypto(format!("bad genesis key: {e}")))?;
        if bytes.len() != 32 {
            return Err(Error::crypto("genesis verifying key must be 32 bytes"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(DevicePublic {
            key_id: self.genesis_key_id.clone(),
            age_recipient: self.genesis_age_recipient.clone(),
            verifying_key: key,
        })
    }
}

pub fn write_bootstrap(relay: &RelayUri, bootstrap: &StoreBootstrap) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(bootstrap).map_err(|e| Error::msg(e.to_string()))?;
    match relay {
        RelayUri::Dir(root) => {
            std::fs::create_dir_all(root)?;
            std::fs::write(root.join("store.json"), bytes)?;
            Ok(())
        }
        RelayUri::Git(remote) => {
            let work = crate::git_relay::default_worktree(&bootstrap.store_id)?;
            crate::git_relay::prepare_worktree(remote, &work)?;
            std::fs::write(work.join("store.json"), bytes)?;
            crate::git_relay::commit_and_push(
                &work,
                &["store.json"],
                "secretspec-peer: store bootstrap",
            )?;
            Ok(())
        }
    }
}

pub fn read_bootstrap(relay: &RelayUri, store_id: &str) -> Result<StoreBootstrap> {
    let path = match relay {
        RelayUri::Dir(root) => root.join("store.json"),
        RelayUri::Git(remote) => {
            let work = crate::git_relay::default_worktree(store_id)?;
            crate::git_relay::prepare_worktree(remote, &work)?;
            work.join("store.json")
        }
    };
    read_bootstrap_path(&path)
}

pub fn read_bootstrap_path(path: &Path) -> Result<StoreBootstrap> {
    let bytes =
        std::fs::read(path).map_err(|e| Error::msg(format!("read {}: {e}", path.display())))?;
    serde_json::from_slice(&bytes).map_err(|e| Error::msg(format!("bad store.json: {e}")))
}

/// Parse `SECRETSPEC_PEER_RELAY` (`dir:…` or `git:…`).
pub fn relay_from_env() -> Result<RelayUri> {
    let raw = std::env::var(CI_RELAY_ENV).map_err(|_| {
        Error::msg(format!(
            "set {CI_RELAY_ENV} to dir:… or git:… to bootstrap a CI replica"
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::msg(format!(
            "set {CI_RELAY_ENV} to dir:… or git:… to bootstrap a CI replica"
        )));
    }
    RelayUri::parse(trimmed)
}

/// True when this process is using a CI identity from the environment.
pub fn ci_identity_env_present() -> bool {
    std::env::var(CI_IDENTITY_ENV)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

/// Remove a partially written replica and SQLite sidecars so a later retry can
/// bootstrap cleanly (avoids a stuck empty `replica.db` that only session-pulls).
fn remove_incomplete_replica(db: &Path) {
    let _ = std::fs::remove_file(db);
    let wal = PathBuf::from(format!("{}-wal", db.display()));
    let shm = PathBuf::from(format!("{}-shm", db.display()));
    let _ = std::fs::remove_file(&wal);
    let _ = std::fs::remove_file(&shm);
}

struct IncompleteReplicaGuard<'a> {
    db: &'a Path,
    armed: bool,
}

impl<'a> IncompleteReplicaGuard<'a> {
    fn arm(db: &'a Path) -> Self {
        Self { db, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for IncompleteReplicaGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            remove_incomplete_replica(self.db);
        }
    }
}

/// Create a local replica for a pre-minted CI identity from the relay bootstrap
/// + ops (no join request / approve). Sets `relay` meta and pulls.
///
/// On failure after `replica.db` is created (empty relay, pull error, …), the
/// incomplete database is removed so lazy retry / `ci-bootstrap` can run again
/// instead of hitting "already has a local replica" or a 60s stale session pull.
pub fn bootstrap_ci_replica(
    store_id: &str,
    identity: DeviceIdentity,
    relay: &RelayUri,
) -> Result<Replica> {
    let db = crate::paths::replica_db_path(store_id)?;
    if db.exists() {
        return Err(Error::msg(format!(
            "store '{store_id}' already has a local replica; refuse to overwrite"
        )));
    }
    let dir = crate::paths::store_dir(store_id)?;
    crate::paths::ensure_dir_private(&dir)?;
    // Validate relay bootstrap before creating any local DB.
    let bootstrap = read_bootstrap(relay, store_id)?;
    if bootstrap.store_id != store_id {
        return Err(Error::msg(format!(
            "relay store.json store_id '{}' does not match requested '{store_id}'",
            bootstrap.store_id
        )));
    }
    let genesis = bootstrap.genesis_public()?;
    let mut cleanup = IncompleteReplicaGuard::arm(&db);
    let mut replica = Replica::bootstrap_empty(&db, store_id, identity)?;
    replica.register_device(genesis)?;
    replica.set_meta("relay", &relay.as_string())?;
    let report = crate::pull_into(&mut replica, relay)?;
    if report.applied == 0 {
        // Drop the open connection before removing files.
        drop(replica);
        if let Some(err) = report.pull_error.as_ref() {
            return Err(Error::msg(format!("CI bootstrap pull failed: {err}")));
        }
        return Err(Error::msg(
            "CI bootstrap pull applied no ops; relay may be empty or unreachable",
        ));
    }
    cleanup.disarm();
    Ok(replica)
}

/// Open an existing replica, or bootstrap one when a CI identity + relay are set
/// and `replica.db` is missing (fresh runner / empty `XDG_DATA_HOME`).
pub fn open_or_bootstrap_ci(
    store_id: &str,
    identity: DeviceIdentity,
) -> Result<(Replica, Option<RelayUri>)> {
    let db = crate::paths::replica_db_path(store_id)?;
    if db.exists() {
        let replica = Replica::open(&db, identity, [])?;
        let mut relay = replica
            .get_meta("relay")?
            .and_then(|u| RelayUri::parse(&u).ok());
        // Prefer an explicit CI relay override (e.g. checked-out `dir:` relay).
        if let Ok(env_relay) = relay_from_env() {
            replica.set_meta("relay", &env_relay.as_string())?;
            relay = Some(env_relay);
        }
        return Ok((replica, relay));
    }
    if !ci_identity_env_present() {
        return Err(Error::msg(format!(
            "no local replica for '{store_id}'; run secretspec-peer join or ci-bootstrap"
        )));
    }
    let relay = relay_from_env()?;
    let replica = bootstrap_ci_replica(store_id, identity, &relay)?;
    Ok((replica, Some(relay)))
}
