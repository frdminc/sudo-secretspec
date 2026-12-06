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

    let admin_id = generate_device();
    let ci_id = generate_device();
    let admin_db = dir.path().join("admin-replica.db");
    let mut a = Replica::init(&admin_db, "plektra", admin_id.clone()).unwrap();
    a.set_meta("relay", &good.as_string()).unwrap();
    write_bootstrap(
        &good,
        &StoreBootstrap::from_admin("plektra", &admin_id.public()),
    )
    .unwrap();
    // Wrong store id on the override relay.
    write_bootstrap(
        &bad,
        &StoreBootstrap::from_admin("other", &admin_id.public()),
    )
    .unwrap();
    a.add_member("ci:nightly", MemberRole::Ci, &ci_id.public())
        .unwrap();
    a.put("plektra/nightly/K", b"v").unwrap();
    sync_both(&mut a, &good).unwrap();
    drop(a);

    // Bootstrap the CI replica from the good relay, then record a sentinel last_pull_unix.
    let ci_bundle = IdentityBundle::from_identity_for_store(
        &ci_id,
        Some("ci:nightly"),
        Some("ci"),
        Some("plektra"),
    );
    let encoded = ci_bundle.encode_env().unwrap();
    let ci_replica = bootstrap_ci_replica("plektra", ci_id.clone(), &good).unwrap();
    ci_replica.set_meta("last_pull_unix", "424242").unwrap();
    drop(ci_replica);

    let bad_uri = format!("dir:{}", bad_relay_root.display());
    let _ci = EnvGuard::set_str(&[(CI_IDENTITY_ENV, &encoded), (CI_RELAY_ENV, &bad_uri)]);
    match open_or_bootstrap_ci("plektra", ci_id.clone()) {
        Ok(_) => panic!("expected mismatched store.json to fail"),
        Err(err) => assert!(
            err.to_string().contains("does not match") || err.to_string().contains("store_id"),
            "{err}"
        ),
    }

    // Prior relay and freshness metadata must remain intact.
    let db = secretspec_peer::paths::replica_db_path("plektra").unwrap();
    let after = Replica::open(&db, ci_id, []).unwrap();
    assert_eq!(
        after.get_meta("relay").unwrap().as_deref(),
        Some(good.as_string().as_str())
    );
    assert_eq!(
        after.get_meta("last_pull_unix").unwrap().as_deref(),
        Some("424242")
    );
}

#[test]
fn non_ci_existing_replica_ignores_ci_relay_env_override() {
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

    let admin_id = generate_device();
    let db = secretspec_peer::paths::replica_db_path("plektra").unwrap();
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let mut a = Replica::init(&db, "plektra", admin_id.clone()).unwrap();
    a.set_meta("relay", &good.as_string()).unwrap();
    a.set_meta("last_pull_unix", "777777").unwrap();
    write_bootstrap(
        &good,
        &StoreBootstrap::from_admin("plektra", &admin_id.public()),
    )
    .unwrap();
    write_bootstrap(
        &bad,
        &StoreBootstrap::from_admin("other", &admin_id.public()),
    )
    .unwrap();
    sync_both(&mut a, &good).unwrap();
    a.set_meta("last_pull_unix", "777777").unwrap();
    drop(a);

    // Even with SECRETSPEC_PEER_RELAY set to a mismatched relay, a normal device
    // without a verified CI identity must ignore the override and keep its relay.
    let bad_uri = format!("dir:{}", bad_relay_root.display());
    let _ci = EnvGuard::set_str(&[(CI_RELAY_ENV, &bad_uri)]);
    let (replica, relay) = open_or_bootstrap_ci("plektra", admin_id).unwrap();
    assert_eq!(
        relay.as_ref().map(RelayUri::as_string),
        Some(good.as_string())
    );
    assert_eq!(
        replica.get_meta("relay").unwrap().as_deref(),
        Some(good.as_string().as_str())
    );
    assert_eq!(
        replica.get_meta("last_pull_unix").unwrap().as_deref(),
        Some("777777")
    );
}

#[test]
fn ci_relay_override_is_session_local_and_preserves_prior_on_failed_refresh() {
    let _env_lock = env_lock();
    let dir = tempdir().unwrap();
    let relay_a_root = dir.path().join("relay-a");
    let relay_b_root = dir.path().join("relay-b");
    let relay_bad_root = dir.path().join("relay-bad");
    std::fs::create_dir_all(&relay_a_root).unwrap();
    std::fs::create_dir_all(&relay_b_root).unwrap();
    std::fs::create_dir_all(&relay_bad_root).unwrap();
    let relay_a = RelayUri::Dir(relay_a_root);
    let relay_b = RelayUri::Dir(relay_b_root.clone());
    let relay_bad = RelayUri::Dir(relay_bad_root.clone());

    let home = dir.path().join("home");
    let xdg = home.join("share");
    std::fs::create_dir_all(&xdg).unwrap();
    let _paths = EnvGuard::set(&[("HOME", home.as_path()), ("XDG_DATA_HOME", xdg.as_path())]);
    unsafe {
        std::env::remove_var(CI_IDENTITY_ENV);
        std::env::remove_var(CI_RELAY_ENV);
        std::env::remove_var(CI_STORE_ENV);
    }

    let admin_id = generate_device();
    let ci_id = generate_device();
    let admin_db = dir.path().join("admin-replica.db");
    let mut a = Replica::init(&admin_db, "plektra", admin_id.clone()).unwrap();
    let bootstrap = StoreBootstrap::from_admin("plektra", &admin_id.public());
    write_bootstrap(&relay_a, &bootstrap).unwrap();
    write_bootstrap(&relay_b, &bootstrap).unwrap();
    write_bootstrap(&relay_bad, &bootstrap).unwrap();

    let a_member = a
        .list_members()
        .unwrap()
        .into_iter()
        .find(|m| m.key_id == admin_id.key_id)
        .unwrap()
        .member_id;
    a.add_member("ci:nightly", MemberRole::Ci, &ci_id.public())
        .unwrap();
    let mut policy = StorePolicy::default();
    policy.upsert_rule(PolicyRule {
        profile: "nightly".into(),
        readers: vec![a_member.clone(), "ci:nightly".into()],
        writers: vec![a_member],
    });
    a.set_policy(&policy).unwrap();
    a.put("plektra/nightly/K1", b"from-a").unwrap();
    sync_both(&mut a, &relay_a).unwrap();

    // Bootstrap CI replica from relay_a.
    let ci_replica = bootstrap_ci_replica("plektra", ci_id.clone(), &relay_a).unwrap();
    ci_replica.set_meta("last_pull_unix", "111111").unwrap();
    drop(ci_replica);

    // Publish an additional secret only to relay_b.
    a.put("plektra/nightly/K2", b"from-b").unwrap();
    sync_both(&mut a, &relay_b).unwrap();
    drop(a);

    let ci_bundle = IdentityBundle::from_identity_for_store(
        &ci_id,
        Some("ci:nightly"),
        Some("ci"),
        Some("plektra"),
    );
    let encoded = ci_bundle.encode_env().unwrap();

    // 1. Successful CI override uses relay_b for this session without overwriting meta["relay"].
    let relay_b_uri = format!("dir:{}", relay_b_root.display());
    {
        let _ci = EnvGuard::set_str(&[(CI_IDENTITY_ENV, &encoded), (CI_RELAY_ENV, &relay_b_uri)]);
        let (ci, active_relay) = open_or_bootstrap_ci("plektra", ci_id.clone()).unwrap();
        assert_eq!(
            active_relay.as_ref().map(RelayUri::as_string),
            Some(relay_b_uri.clone())
        );
        match ci.get("plektra/nightly/K2").unwrap() {
            ItemState::Value { value, .. } => assert_eq!(value, b"from-b"),
            other => panic!("expected K2 from session override relay: {other:?}"),
        }
        assert_eq!(
            ci.get_meta("relay").unwrap().as_deref(),
            Some(relay_a.as_string().as_str()),
            "session-local CI relay override must not overwrite saved relay meta"
        );
        ci.set_meta("last_pull_unix", "222222").unwrap();
    }

    // 2. Failed refresh (corrupt op on relay_bad) returns error and preserves prior config.
    let bad_ops_dir = relay_bad_root.join("ops/00");
    std::fs::create_dir_all(&bad_ops_dir).unwrap();
    std::fs::write(bad_ops_dir.join("00deadbeef.op"), b"not-a-valid-op").unwrap();
    let relay_bad_uri = format!("dir:{}", relay_bad_root.display());
    {
        let _ci = EnvGuard::set_str(&[(CI_IDENTITY_ENV, &encoded), (CI_RELAY_ENV, &relay_bad_uri)]);
        let err = match open_or_bootstrap_ci("plektra", ci_id.clone()) {
            Ok(_) => panic!("expected corrupt-op pull to fail"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("pull failed"),
            "unexpected error: {err}"
        );
    }

    // Subsequent normal open still sees relay_a and prior last_pull_unix.
    let (normal, normal_relay) = open_or_bootstrap_ci("plektra", ci_id).unwrap();
    assert_eq!(
        normal_relay.as_ref().map(RelayUri::as_string),
        Some(relay_a.as_string())
    );
    assert_eq!(
        normal.get_meta("relay").unwrap().as_deref(),
        Some(relay_a.as_string().as_str())
    );
    assert_eq!(
        normal.get_meta("last_pull_unix").unwrap().as_deref(),
        Some("222222")
    );
}

#[test]
fn provider_rejects_invalid_store_id_from_every_selector_source() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let xdg = home.join("share");
    std::fs::create_dir_all(&xdg).unwrap();
    let bin = env!("CARGO_BIN_EXE_secretspec-peer");

    let run_provider = |args: &[&str], envs: &[(&str, &str)]| {
        let mut cmd = std::process::Command::new(bin);
        cmd.arg("provider")
            .args(args)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", &xdg)
            .env_remove(CI_STORE_ENV)
            .env_remove(CI_IDENTITY_ENV)
            .env_remove(CI_RELAY_ENV);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // 1. CLI --store selector
    let out = run_provider(&["--store", "../escape"], &[]);
    assert!(!out.status.success(), "--store ../escape must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("store id must be"),
        "expected store id error, got: {stderr}"
    );

    // 2. SECRETSPEC_PEER_STORE env selector
    let out = run_provider(&[], &[(CI_STORE_ENV, "a/b")]);
    assert!(!out.status.success(), "SECRETSPEC_PEER_STORE=a/b must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("store id must be"),
        "expected store id error, got: {stderr}"
    );

    // 3. SECRETSPEC_PEER_IDENTITY bundle store_id selector
    let id = generate_device();
    let bad_bundle = IdentityBundle::from_identity_for_store(
        &id,
        Some("ci:nightly"),
        Some("ci"),
        Some("../escape"),
    )
    .encode_env()
    .unwrap();
    let out = run_provider(&[], &[(CI_IDENTITY_ENV, &bad_bundle)]);
    assert!(
        !out.status.success(),
        "CI bundle with invalid store_id must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("store id must be"),
        "expected store id error, got: {stderr}"
    );

    // 4. Local data_home discovery ignores invalid directory names
    let invalid_dir = xdg.join("secretspec-peer/bad.store");
    std::fs::create_dir_all(&invalid_dir).unwrap();
    std::fs::write(invalid_dir.join("replica.db"), b"dummy").unwrap();
    let out = run_provider(&[], &[]);
    assert!(
        !out.status.success(),
        "invalid local store dir must not be selected"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no local peer store"),
        "expected invalid dir to be ignored, got: {stderr}"
    );
    assert!(
        !dir.path().join("escape").exists(),
        "must not create files outside data_home"
    );
}
