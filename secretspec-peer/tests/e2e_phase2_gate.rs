//! Phase 2 end-to-end gate (two replicas + dir: relay).
//!
//! 1. Offline writes to different keys converge after sync
//! 2. Concurrent rotation of one key → conflict → resolve
//! 3. Revoke prints rotation debt (via API)
//! 4. CI identity decrypts only its profile

use secretspec_peer::bootstrap::{StoreBootstrap, write_bootstrap};
use secretspec_peer::identity_store::IdentityBundle;
use secretspec_peer::policy::{PolicyRule, StorePolicy};
use secretspec_peer::sync::{RelayUri, sync_both};
use secretspec_peer::{ItemState, MemberRole, Replica, generate_device, list_op_files};
use std::collections::HashSet;
use tempfile::tempdir;

#[test]
fn phase2_e2e_gate_dir_relay() {
    let dir = tempdir().unwrap();
    let relay_root = dir.path().join("relay");
    std::fs::create_dir_all(&relay_root).unwrap();
    let relay = RelayUri::Dir(relay_root.clone());

    // --- Admin replica A ---
    let a_id = generate_device();
    let a_path = dir.path().join("a/replica.db");
    let mut a = Replica::init(&a_path, "demo", a_id.clone()).unwrap();
    a.set_meta("relay", &relay.as_string()).unwrap();
    write_bootstrap(&relay, &StoreBootstrap::from_admin("demo", &a_id.public())).unwrap();
    sync_both(&mut a, &relay).unwrap();

    // --- Member B joins ---
    let b_id = generate_device();
    let b_member = format!("member:{}", &b_id.key_id[..16]);
    let b_path = dir.path().join("b/replica.db");
    let mut b = Replica::bootstrap_empty(&b_path, "demo", b_id.clone()).unwrap();
    b.register_device(a_id.public()).unwrap();
    b.set_meta("relay", &relay.as_string()).unwrap();
    secretspec_peer::pull_into(&mut b, &relay).unwrap();

    a.add_member(&b_member, MemberRole::Member, &b_id.public())
        .unwrap();
    sync_both(&mut a, &relay).unwrap();
    secretspec_peer::pull_into(&mut b, &relay).unwrap();

    // --- CI identity for nightly only ---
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
        profile: "dev".into(),
        readers: vec![a_member.clone(), b_member.clone()],
        writers: vec![a_member.clone(), b_member.clone()],
    });
    policy.upsert_rule(PolicyRule {
        profile: "nightly".into(),
        readers: vec![a_member.clone(), ci_member.clone()],
        writers: vec![a_member.clone()],
    });
    a.set_policy(&policy).unwrap();
    sync_both(&mut a, &relay).unwrap();
    secretspec_peer::pull_into(&mut b, &relay).unwrap();

    // 1) Offline writes to different keys converge
    let key1 = "demo/dev/KEY1";
    let key2 = "demo/dev/KEY2";
    a.put(key1, b"alpha").unwrap();
    b.put(key2, b"beta").unwrap();
    // No sync yet — each has only its own.
    assert!(matches!(a.get(key2).unwrap(), ItemState::Missing));
    assert!(matches!(b.get(key1).unwrap(), ItemState::Missing));
    // Each pushes while offline from the other, then both pull again.
    secretspec_peer::push_from(&a, &relay).unwrap();
    secretspec_peer::push_from(&b, &relay).unwrap();
    secretspec_peer::pull_into(&mut a, &relay).unwrap();
    secretspec_peer::pull_into(&mut b, &relay).unwrap();
    assert!(matches!(a.get(key1).unwrap(), ItemState::Value { value, .. } if value == b"alpha"));
    assert!(matches!(a.get(key2).unwrap(), ItemState::Value { value, .. } if value == b"beta"));
    assert!(matches!(b.get(key1).unwrap(), ItemState::Value { value, .. } if value == b"alpha"));
    assert!(matches!(b.get(key2).unwrap(), ItemState::Value { value, .. } if value == b"beta"));

    // 2) Concurrent rotation → conflict → resolve
    let shared = "demo/dev/SHARED";
    a.put(shared, b"base").unwrap();
    sync_both(&mut a, &relay).unwrap();
    secretspec_peer::pull_into(&mut b, &relay).unwrap();
    let op_a = a.put(shared, b"from-a").unwrap();
    let op_b = b.put(shared, b"from-b").unwrap();
    a.import_bytes(&op_b.raw).unwrap();
    b.import_bytes(&op_a.raw).unwrap();
    assert!(matches!(a.get(shared).unwrap(), ItemState::Conflict { .. }));
    assert!(matches!(b.get(shared).unwrap(), ItemState::Conflict { .. }));
    let resolved = a.resolve_keep(shared, &op_b.outer.op_id).unwrap();
    b.import_bytes(&resolved.raw).unwrap();
    assert!(matches!(
        a.get(shared).unwrap(),
        ItemState::Value { value, .. } if value == b"from-b"
    ));
    assert!(matches!(
        b.get(shared).unwrap(),
        ItemState::Value { value, .. } if value == b"from-b"
    ));
    sync_both(&mut a, &relay).unwrap();

    // 4) CI decrypts only nightly (before revoke, while still a member)
    let nightly = "demo/nightly/KEY";
    let dev_only = "demo/dev/PRIVATE";
    a.put(nightly, b"nightly-secret").unwrap();
    a.put(dev_only, b"dev-secret").unwrap();
    sync_both(&mut a, &relay).unwrap();

    let ci_path = dir.path().join("ci/replica.db");
    let mut ci = Replica::bootstrap_empty(&ci_path, "demo", ci_id.clone()).unwrap();
    ci.register_device(a_id.public()).unwrap();
    secretspec_peer::pull_into(&mut ci, &relay).unwrap();
    // Register remaining devices from imported ops happens via device_keys.
    match ci.get(nightly).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"nightly-secret"),
        other => panic!("CI must read nightly: {other:?}"),
    }
    match ci.get(dev_only).unwrap() {
        ItemState::Value { .. } => panic!("CI must not decrypt dev"),
        ItemState::Missing | ItemState::Tombstone { .. } => {}
        ItemState::Conflict { heads } => {
            // Conflict with undecryptable heads still surfaces; values must be absent.
            assert!(heads.iter().all(|h| h.value.is_none()));
        }
    }
    // CI cannot write.
    assert!(ci.put(nightly, b"nope").is_err());

    // CI bundle round-trip
    let bundle = IdentityBundle::from_identity(&ci_id, Some(&ci_member), Some("ci"));
    let env = bundle.encode_env().unwrap();
    let again = IdentityBundle::decode_env(&env).unwrap();
    assert_eq!(again.key_id, ci_id.key_id);

    // 3) Revoke B → rotation debt includes items B could read
    let debt = a.rotation_debt(&b_member).unwrap();
    assert!(
        debt.iter()
            .any(|i| i == shared || i == key1 || i == key2 || i == dev_only),
        "expected rotation debt covering B-readable items, got {debt:?}"
    );
    a.remove_member(&b_member).unwrap();
    println!("revoked {b_member}");
    println!("rotation debt:");
    for item in &debt {
        println!("  {item}  — rotate at the vendor, then secretspec set again");
    }
    assert!(!debt.is_empty(), "revoke must report rotation debt");

    // Relay must not contain replica.db
    assert!(!relay_root.join("replica.db").exists());
    let ops = list_op_files(&relay_root).unwrap();
    assert!(!ops.is_empty());
    let ids: HashSet<_> = ops.into_iter().map(|(id, _)| id).collect();
    assert!(ids.len() >= 3);
}

#[test]
fn phase2_git_relay_local_bare() {
    let dir = tempdir().unwrap();
    let bare = dir.path().join("relay.git");
    std::fs::create_dir_all(&bare).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&bare)
        .status()
        .expect("git");
    assert!(status.success());

    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".local/share/secretspec-peer/demogit")).unwrap();
    // Isolate path helpers for this test only (serial within this file).
    let prev_home = std::env::var_os("HOME");
    let prev_xdg = std::env::var_os("XDG_DATA_HOME");
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    }
    struct EnvGuard {
        home: Option<std::ffi::OsString>,
        xdg: Option<std::ffi::OsString>,
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.home {
                    Some(v) => std::env::set_var("HOME", v),
                    None => std::env::remove_var("HOME"),
                }
                match &self.xdg {
                    Some(v) => std::env::set_var("XDG_DATA_HOME", v),
                    None => std::env::remove_var("XDG_DATA_HOME"),
                }
            }
        }
    }
    let _guard = EnvGuard {
        home: prev_home,
        xdg: prev_xdg,
    };

    let relay = RelayUri::Git(bare.to_string_lossy().into_owned());
    let id = generate_device();
    let path = dir.path().join("replica.db");
    let mut r = Replica::init(&path, "demogit", id.clone()).unwrap();
    r.set_meta("relay", &relay.as_string()).unwrap();
    write_bootstrap(&relay, &StoreBootstrap::from_admin("demogit", &id.public())).unwrap();
    r.put("p/default/K", b"v").unwrap();
    let report = sync_both(&mut r, &relay).unwrap();
    assert!(
        report.push_error.is_none(),
        "git push error: {:?}",
        report.push_error
    );
    assert!(report.pushed >= 1);
    let work = secretspec_peer::git_relay::default_worktree("demogit").unwrap();
    assert!(!work.join("replica.db").exists());
}
