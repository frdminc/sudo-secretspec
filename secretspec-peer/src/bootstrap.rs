//! Relay-side store metadata so joiners can verify the genesis author.
//! Also CI replica bootstrap from a minted identity + relay (no join/approve).

use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, DevicePublic};
use crate::identity_store::{CI_IDENTITY_ENV, CI_RELAY_ENV, IdentityBundle};
use crate::replica::Replica;
use crate::sync::RelayUri;
use crate::types::MemberRole;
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

/// Remove a temp bootstrap DB and SQLite sidecars. Never points at the live
/// `replica.db` path — only the attempt-private temp file.
fn remove_replica_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let shm = PathBuf::from(format!("{}-shm", path.display()));
    let _ = std::fs::remove_file(&wal);
    let _ = std::fs::remove_file(&shm);
}

struct TempReplicaGuard {
    path: PathBuf,
    armed: bool,
}

impl TempReplicaGuard {
    fn arm(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempReplicaGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_replica_files(&self.path);
        }
    }
}

fn validate_relay_bootstrap(relay: &RelayUri, store_id: &str) -> Result<StoreBootstrap> {
    let bootstrap = read_bootstrap(relay, store_id)?;
    if bootstrap.store_id != store_id {
        return Err(Error::msg(format!(
            "relay store.json store_id '{}' does not match requested '{store_id}'",
            bootstrap.store_id
        )));
    }
    Ok(bootstrap)
}

/// Publish a completed temp replica to `replica.db` without replacing a live DB.
/// Uses `hard_link` on Unix so an existing destination fails instead of being
/// overwritten; falls back to exists-check + rename elsewhere.
fn publish_replica(tmp: &Path, db: &Path) -> Result<()> {
    if db.exists() {
        return Err(Error::msg(
            "store already has a local replica; refuse to overwrite",
        ));
    }
    #[cfg(unix)]
    {
        match std::fs::hard_link(tmp, db) {
            Ok(()) => {
                remove_replica_files(tmp);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::msg(
                "store already has a local replica; refuse to overwrite",
            )),
            Err(e) => Err(Error::msg(format!(
                "publish CI replica to {}: {e}",
                db.display()
            ))),
        }
    }
    #[cfg(not(unix))]
    {
        if db.exists() {
            return Err(Error::msg(
                "store already has a local replica; refuse to overwrite",
            ));
        }
        std::fs::rename(tmp, db)
            .map_err(|e| Error::msg(format!("publish CI replica to {}: {e}", db.display())))
    }
}

fn require_complete_pull(report: &crate::sync::SyncReport) -> Result<()> {
    if let Some(err) = report.pull_error.as_ref() {
        return Err(Error::msg(format!("CI bootstrap pull failed: {err}")));
    }
    if report.applied == 0 {
        return Err(Error::msg(
            "CI bootstrap pull applied no ops; relay may be empty or unreachable",
        ));
    }
    Ok(())
}

/// Create a local replica for a pre-minted CI identity from the relay bootstrap
/// + ops (no join request / approve). Sets `relay` meta and pulls.
///
/// Work happens in an attempt-private temp DB; only a successful pull is
/// published to `replica.db`. Failure removes the temp file only — never a
/// live replica another process may already be using.
pub fn bootstrap_ci_replica(
    store_id: &str,
    identity: DeviceIdentity,
    relay: &RelayUri,
) -> Result<Replica> {
    crate::paths::validate_store_id(store_id)?;
    let db = crate::paths::replica_db_path(store_id)?;
    if db.exists() {
        return Err(Error::msg(format!(
            "store '{store_id}' already has a local replica; refuse to overwrite"
        )));
    }
    let dir = crate::paths::store_dir(store_id)?;
    crate::paths::ensure_dir_private(&dir)?;
    let bootstrap = validate_relay_bootstrap(relay, store_id)?;
    let genesis = bootstrap.genesis_public()?;

    let tmp = dir.join(format!(
        "replica.db.bootstrap-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut cleanup = TempReplicaGuard::arm(tmp.clone());
    let mut replica = Replica::bootstrap_empty(&tmp, store_id, identity.clone())?;
    replica.register_device(genesis)?;
    replica.set_meta("relay", &relay.as_string())?;
    let report = crate::pull_into(&mut replica, relay)?;
    if let Err(e) = require_complete_pull(&report) {
        drop(replica);
        return Err(e);
    }
    // Close before publishing so SQLite sidecars are flushed.
    drop(replica);
    publish_replica(&tmp, &db)?;
    cleanup.disarm();
    Replica::open(&db, identity, [])
}

fn ci_bundle_matches_identity(store_id: &str, identity: &DeviceIdentity) -> bool {
    let Ok(raw) = std::env::var(CI_IDENTITY_ENV) else {
        return false;
    };
    if raw.trim().is_empty() {
        return false;
    }
    let Ok(bundle) = IdentityBundle::decode_env(&raw) else {
        return false;
    };
    if bundle.role.as_deref() != Some("ci") {
        return false;
    }
    if let Some(bundle_store) = bundle.store_id.as_deref().filter(|s| !s.is_empty()) {
        if bundle_store != store_id {
            return false;
        }
    }
    match bundle.to_identity() {
        Ok(bundle_id) => bundle_id.key_id == identity.key_id,
        Err(_) => false,
    }
}

fn is_verified_ci_context(replica: &Replica, store_id: &str, identity: &DeviceIdentity) -> bool {
    if !ci_bundle_matches_identity(store_id, identity) {
        return false;
    }
    replica
        .list_members()
        .map(|members| {
            members.iter().any(|m| {
                m.active && m.key_id == identity.key_id && matches!(m.role, MemberRole::Ci)
            })
        })
        .unwrap_or(false)
}

fn ci_relay_env_present() -> bool {
    std::env::var(CI_RELAY_ENV)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

fn restore_last_pull(replica: &Replica, prior: Option<&str>) {
    match prior {
        Some(value) => {
            let _ = replica.set_meta("last_pull_unix", value);
        }
        None => {
            let _ = replica.delete_meta("last_pull_unix");
        }
    }
}

/// Apply `SECRETSPEC_PEER_RELAY` for a verified CI session on an existing replica:
/// validate `store.json` and pull immediately without persisting the override into
/// `meta["relay"]`. On failure, preserve prior replica configuration and freshness.
fn apply_ci_relay_override(
    replica: &mut Replica,
    store_id: &str,
    env_relay: RelayUri,
) -> Result<RelayUri> {
    let _ = validate_relay_bootstrap(&env_relay, store_id)?;
    let prior_last_pull = replica.get_meta("last_pull_unix")?;
    let report = match crate::pull_into(replica, &env_relay) {
        Ok(report) => report,
        Err(err) => {
            restore_last_pull(replica, prior_last_pull.as_deref());
            return Err(err);
        }
    };
    if let Some(err) = report.pull_error.as_ref() {
        restore_last_pull(replica, prior_last_pull.as_deref());
        return Err(Error::msg(format!("CI relay override pull failed: {err}")));
    }
    Ok(env_relay)
}

/// Open an existing replica, or bootstrap one when a verified CI identity + relay
/// are set and `replica.db` is missing (fresh runner / empty `XDG_DATA_HOME`).
pub fn open_or_bootstrap_ci(
    store_id: &str,
    identity: DeviceIdentity,
) -> Result<(Replica, Option<RelayUri>)> {
    crate::paths::validate_store_id(store_id)?;
    let db = crate::paths::replica_db_path(store_id)?;
    if db.exists() {
        let mut replica = Replica::open(&db, identity.clone(), [])?;
        let relay =
            if is_verified_ci_context(&replica, store_id, &identity) && ci_relay_env_present() {
                let env_relay = relay_from_env()?;
                Some(apply_ci_relay_override(&mut replica, store_id, env_relay)?)
            } else {
                replica
                    .get_meta("relay")?
                    .and_then(|u| RelayUri::parse(&u).ok())
            };
        return Ok((replica, relay));
    }
    if !ci_bundle_matches_identity(store_id, &identity) {
        return Err(Error::msg(format!(
            "no local replica for '{store_id}'; run secretspec-peer join or ci-bootstrap"
        )));
    }
    let relay = relay_from_env()?;
    let replica = bootstrap_ci_replica(store_id, identity, &relay)?;
    Ok((replica, Some(relay)))
}
