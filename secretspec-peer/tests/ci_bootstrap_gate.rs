//! Conformance gate for #46: ci-identity → fresh XDG_DATA_HOME → bootstrap → read.
//!
//! Mirrors a GitHub-hosted runner: minted CI identity, empty data home, dir: relay
//! (workflow clones the relay then sets SECRETSPEC_PEER_RELAY=dir:…).

use secretspec_peer::bootstrap::{
    StoreBootstrap, bootstrap_ci_replica, open_or_bootstrap_ci, write_bootstrap,
};
use secretspec_peer::identity_store::{
    CI_IDENTITY_ENV, CI_RELAY_ENV, CI_STORE_ENV, IdentityBundle,
};
use secretspec_peer::policy::{PolicyRule, StorePolicy};
use secretspec_peer::sync::{RelayUri, sync_both};
use secretspec_peer::{ItemState, MemberRole, Replica, generate_device};
use std::ffi::OsString;
use std::sync::{Mutex, OnceLock};
use tempfile::tempdir;

/// HOME / XDG_DATA_HOME / CI_* env mutations must not run in parallel.
fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct EnvGuard {
    keys: Vec<(OsString, Option<OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&str, &std::path::Path)]) -> Self {
        let mut keys = Vec::new();
        for (key, value) in pairs {
            let key_os: OsString = (*key).into();
            keys.push((key_os.clone(), std::env::var_os(&key_os)));
            unsafe {
                std::env::set_var(&key_os, value);
            }
        }
        Self { keys }
    }

    fn set_str(pairs: &[(&str, &str)]) -> Self {
        let mut keys = Vec::new();
        for (key, value) in pairs {
            let key_os: OsString = (*key).into();
            keys.push((key_os.clone(), std::env::var_os(&key_os)));
            unsafe {
                std::env::set_var(&key_os, value);
            }
        }
        Self { keys }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        unsafe {
            for (key, prev) in self.keys.drain(..) {
                match prev {
                    Some(v) => std::env::set_var(&key, v),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }
}

#[test]
fn ci_identity_fresh_xdg_bootstraps_and_reads_nightly() {
    let _env_lock = env_lock();
    let dir = tempdir().unwrap();
    let relay_root = dir.path().join("relay");
    std::fs::create_dir_all(&relay_root).unwrap();
    let relay = RelayUri::Dir(relay_root.clone());

    // --- Admin publishes store + nightly secret ---
    let admin_home = dir.path().join("admin-home");
    let admin_xdg = admin_home.join("share");
    let _admin_env = EnvGuard::set(&[
        ("HOME", admin_home.as_path()),
        ("XDG_DATA_HOME", admin_xdg.as_path()),
    ]);
    // Clear CI env so admin path uses on-disk identity.
    unsafe {
        std::env::remove_var(CI_IDENTITY_ENV);
        std::env::remove_var(CI_RELAY_ENV);
        std::env::remove_var(CI_STORE_ENV);
    }

    let a_id = generate_device();
    let a_path = admin_home.join("replica.db");
    let mut a = Replica::init(&a_path, "plektra", a_id.clone()).unwrap();
    a.set_meta("relay", &relay.as_string()).unwrap();
    write_bootstrap(
        &relay,
        &StoreBootstrap::from_admin("plektra", &a_id.public()),
    )
    .unwrap();
    sync_both(&mut a, &relay).unwrap();

    let ci_id = generate_device();
    let ci_member = "ci:nightly".to_string();
    a.add_member(&ci_member, MemberRole::Ci, &ci_id.public())
        .unwrap();
    let a_member = a
        .list_members()
        .unwrap()
        .into_iter()
        .find(|m| m.key_id == a_id.key_id)
        .unwrap()
        .member_id;
    let mut policy = StorePolicy::default();
    policy.upsert_rule(PolicyRule {
        profile: "nightly".into(),
        readers: vec![a_member.clone(), ci_member.clone()],
        writers: vec![a_member.clone()],
    });
    a.set_policy(&policy).unwrap();
    a.put("plektra/nightly/KEY", b"nightly-secret").unwrap();
    sync_both(&mut a, &relay).unwrap();

    let bundle = IdentityBundle::from_identity_for_store(
        &ci_id,
        Some(&ci_member),
        Some("ci"),
        Some("plektra"),
    );
    let encoded = bundle.encode_env().unwrap();
    assert_eq!(
        IdentityBundle::decode_env(&encoded)
            .unwrap()
            .store_id
            .as_deref(),
        Some("plektra")
    );

    // Drop admin env before switching to fresh CI home.
    drop(_admin_env);

    // --- Fresh runner: empty XDG_DATA_HOME, CI env only ---
    let ci_home = dir.path().join("ci-home");
    let ci_xdg = ci_home.join("share");
    std::fs::create_dir_all(&ci_xdg).unwrap();
    let _ci_paths = EnvGuard::set(&[
        ("HOME", ci_home.as_path()),
        ("XDG_DATA_HOME", ci_xdg.as_path()),
    ]);
    let relay_uri = format!("dir:{}", relay_root.display());
    let _ci_env = EnvGuard::set_str(&[
        (CI_IDENTITY_ENV, &encoded),
        (CI_RELAY_ENV, &relay_uri),
        (CI_STORE_ENV, "plektra"),
    ]);

    assert!(
        !secretspec_peer::paths::replica_db_path("plektra")
            .unwrap()
            .exists(),
        "fresh runner must start without replica.db"
    );

    let identity = bundle.to_identity().unwrap();
    let (ci, _relay) = open_or_bootstrap_ci("plektra", identity).unwrap();
    match ci.get("plektra/nightly/KEY").unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"nightly-secret"),
        other => panic!("CI must read nightly after bootstrap: {other:?}"),
    }
    assert!(
        secretspec_peer::paths::replica_db_path("plektra")
            .unwrap()
            .exists()
    );
}

#[test]
fn ci_bootstrap_refuses_overwrite_existing_replica() {
    let _env_lock = env_lock();
    let dir = tempdir().unwrap();
    let relay_root = dir.path().join("relay");
    std::fs::create_dir_all(&relay_root).unwrap();
    let relay = RelayUri::Dir(relay_root);
    let id = generate_device();
    let path = dir.path().join("replica.db");
    let mut r = Replica::init(&path, "demo", id.clone()).unwrap();
    write_bootstrap(&relay, &StoreBootstrap::from_admin("demo", &id.public())).unwrap();
    r.set_meta("relay", &relay.as_string()).unwrap();
    sync_both(&mut r, &relay).unwrap();

    // Point paths at this replica location via a store dir layout.
    let home = dir.path().join("home");
    let xdg = home.join("share");
    let store = xdg.join("secretspec-peer/demo");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::rename(&path, store.join("replica.db")).unwrap();
    let _env = EnvGuard::set(&[("HOME", home.as_path()), ("XDG_DATA_HOME", xdg.as_path())]);
    match bootstrap_ci_replica("demo", id, &relay) {
        Ok(_) => panic!("expected refuse-overwrite error"),
        Err(err) => assert!(
            err.to_string().contains("already has a local replica"),
            "{err}"
        ),
    }
}

#[test]
fn ci_bootstrap_removes_incomplete_replica_when_pull_applies_nothing() {
    let _env_lock = env_lock();
    let dir = tempdir().unwrap();
    let relay_root = dir.path().join("relay");
    std::fs::create_dir_all(&relay_root).unwrap();
    let relay = RelayUri::Dir(relay_root);
    // store.json present, but no ops published yet.
    let id = generate_device();
    write_bootstrap(&relay, &StoreBootstrap::from_admin("empty", &id.public())).unwrap();

    let home = dir.path().join("home");
    let xdg = home.join("share");
    std::fs::create_dir_all(&xdg).unwrap();
    let _env = EnvGuard::set(&[("HOME", home.as_path()), ("XDG_DATA_HOME", xdg.as_path())]);
    unsafe {
        std::env::remove_var(CI_IDENTITY_ENV);
        std::env::remove_var(CI_RELAY_ENV);
        std::env::remove_var(CI_STORE_ENV);
    }

    let db = secretspec_peer::paths::replica_db_path("empty").unwrap();
    let store = secretspec_peer::paths::store_dir("empty").unwrap();
    assert!(!db.exists());
    match bootstrap_ci_replica("empty", id, &relay) {
        Ok(_) => panic!("expected empty-relay bootstrap failure"),
        Err(err) => assert!(
            err.to_string().contains("applied no ops") || err.to_string().contains("pull failed"),
            "{err}"
        ),
    }
    assert!(!db.exists(), "must not publish incomplete replica.db");
    // Attempt-private temp DBs must be cleaned up (never leave bootstrap-* files).
    if store.exists() {
        for entry in std::fs::read_dir(&store).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("replica.db.bootstrap-"),
                "leftover temp replica: {name}"
            );
        }
    }
}

#[test]
fn ci_relay_override_rejects_mismatched_store_json() {
    let _env_lock = env_lock();
    let dir = tempdir().unwrap();
    let good_relay_root = dir.path().join("good-relay");
    let bad_relay_root = dir.path().join("bad-relay");
    std::fs::create_dir_all(&good_relay_root).unwrap();
    std::fs::create_dir_all(&bad_relay_root).unwrap();
    let good = RelayUri::Dir(good_relay_root);
    let bad = RelayUri::Dir(bad_relay_root.clone());

    let home = dir.path().join("home");
    let xdg = home.join("share");
    std::fs::create_dir_all(&xdg).unwrap();
    let _paths = EnvGuard::set(&[("HOME", home.as_path()), ("XDG_DATA_HOME", xdg.as_path())]);
    unsafe {
        std::env::remove_var(CI_IDENTITY_ENV);
        std::env::remove_var(CI_RELAY_ENV);
        std::env::remove_var(CI_STORE_ENV);
    }

    let id = generate_device();
    let db = secretspec_peer::paths::replica_db_path("plektra").unwrap();
    let mut a = Replica::init(&db, "plektra", id.clone()).unwrap();
    a.set_meta("relay", &good.as_string()).unwrap();
    write_bootstrap(&good, &StoreBootstrap::from_admin("plektra", &id.public())).unwrap();
    // Wrong store id on the override relay.
    write_bootstrap(&bad, &StoreBootstrap::from_admin("other", &id.public())).unwrap();
    a.put("plektra/nightly/K", b"v").unwrap();
    sync_both(&mut a, &good).unwrap();
    drop(a);

    let bad_uri = format!("dir:{}", bad_relay_root.display());
    let _ci = EnvGuard::set_str(&[(CI_RELAY_ENV, &bad_uri)]);
    match open_or_bootstrap_ci("plektra", id) {
        Ok(_) => panic!("expected mismatched store.json to fail"),
        Err(err) => assert!(
            err.to_string().contains("does not match") || err.to_string().contains("store_id"),
            "{err}"
        ),
    }
}
