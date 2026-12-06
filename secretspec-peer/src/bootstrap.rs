//! Relay-side store metadata so joiners can verify the genesis author.
//! Also CI replica bootstrap from a minted identity + relay (no join/approve).

use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, DevicePublic};
use crate::identity_store::{CI_IDENTITY_ENV, CI_RELAY_ENV, CI_STORE_ENV, IdentityBundle};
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

/// Resolve the peer store id for the provider / CI entrypoints.
///
/// Selector sources (first match wins), each checked with
/// [`crate::paths::validate_store_id`]:
/// 1. `SECRETSPEC_PEER_STORE`
/// 2. `store_id` on a CI identity bundle
/// 3. The sole plain-named local replica under the data home
pub fn resolve_provider_store() -> Result<String> {
    if let Ok(store) = std::env::var(CI_STORE_ENV) {
        if !store.is_empty() {
            crate::paths::validate_store_id(&store)?;
            return Ok(store);
        }
    }
    if let Ok(env) = std::env::var(CI_IDENTITY_ENV) {
        if !env.trim().is_empty() {
            if let Ok(bundle) = IdentityBundle::decode_env(&env) {
                if let Some(store) = bundle.store_id.filter(|s| !s.is_empty()) {
                    crate::paths::validate_store_id(&store)?;
                    return Ok(store);
                }
            }
        }
    }
    let home = crate::paths::data_home()?;
    let mut stores = Vec::new();
    if home.exists() {
        for entry in std::fs::read_dir(&home)? {
            let entry = entry?;
            if entry.path().join("replica.db").exists() {
                if let Some(name) = entry.file_name().to_str() {
                    if crate::paths::validate_store_id(name).is_ok() {
                        stores.push(name.to_string());
                    }
                }
            }
        }
    }
    match stores.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(Error::msg(format!(
            "no local peer store; set {CI_STORE_ENV} or run secretspec-peer ci-bootstrap / init"
        ))),
        _ => Err(Error::msg(format!(
            "multiple peer stores; set {CI_STORE_ENV} or use a per-store claim"
        ))),
    }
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

/// Apply `SECRETSPEC_PEER_RELAY` for a verified CI session: validate
/// `store.json`, try the pull on a disposable snapshot, and only then import
/// new ops + persist relay meta on the live replica.
///
/// `pull_into` commits ops as it goes and may set `pull_error` after some
/// imports succeed. Refreshing the live DB directly would leave foreign ops
/// while `relay` still named the prior URI. A failed refresh therefore discards
/// the snapshot and leaves the live replica untouched.
fn apply_ci_relay_override(
    replica: &mut Replica,
    store_id: &str,
    env_relay: RelayUri,
) -> Result<RelayUri> {
    if !ci_identity_env_present() {
        return Err(Error::msg(format!(
            "CI relay override requires {CI_IDENTITY_ENV}"
        )));
    }
    let _ = validate_relay_bootstrap(&env_relay, store_id)?;
    let previous_relay = replica.get_meta("relay")?;
    let before_ids = replica.known_op_ids()?;

    let dir = crate::paths::store_dir(store_id)?;
    let tmp = dir.join(format!(
        "replica.db.override-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut cleanup = TempReplicaGuard::arm(tmp.clone());
    replica.snapshot_to(&tmp)?;
    let identity = replica.identity().clone();
    let mut trial = Replica::open(&tmp, identity, [])?;
    let report = match crate::pull_into(&mut trial, &env_relay) {
        Ok(report) => report,
        Err(e) => {
            drop(trial);
            return Err(e);
        }
    };
    if let Some(err) = report.pull_error.as_ref() {
        drop(trial);
        return Err(Error::msg(format!("CI relay override pull failed: {err}")));
    }

    // Trial succeeded: copy only newly seen ops into the live replica, then
    // persist the override relay. Live meta/ops were untouched until here.
    let trial_pull = trial.get_meta("last_pull_unix")?;
    for (op_id, raw) in trial.export_all_raw_with_ids()? {
        if before_ids.contains(&op_id) {
            continue;
        }
        let _ = replica.import_bytes(&raw)?;
    }
    drop(trial);
    cleanup.disarm();
    remove_replica_files(&tmp);

    let changed = previous_relay
        .as_ref()
        .map(|p| p != &env_relay.as_string())
        .unwrap_or(true);
    if changed {
        replica.set_meta("relay", &env_relay.as_string())?;
    }
    if let Some(ts) = trial_pull {
        replica.set_meta("last_pull_unix", &ts)?;
    }
    Ok(env_relay)
}

/// Open an existing replica, or bootstrap one when a CI identity + relay are set
/// and `replica.db` is missing (fresh runner / empty `XDG_DATA_HOME`).
pub fn open_or_bootstrap_ci(
    store_id: &str,
    identity: DeviceIdentity,
) -> Result<(Replica, Option<RelayUri>)> {
    crate::paths::validate_store_id(store_id)?;
    let db = crate::paths::replica_db_path(store_id)?;
    if db.exists() {
        let mut replica = Replica::open(&db, identity, [])?;
        // Ambient SECRETSPEC_PEER_RELAY must not rewrite an existing replica
        // unless this process also carries a CI identity.
        let relay = if ci_identity_env_present() {
            if let Ok(env_relay) = relay_from_env() {
                Some(apply_ci_relay_override(&mut replica, store_id, env_relay)?)
            } else {
                replica
                    .get_meta("relay")?
                    .and_then(|u| RelayUri::parse(&u).ok())
            }
        } else {
            replica
                .get_meta("relay")?
                .and_then(|u| RelayUri::parse(&u).ok())
        };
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
