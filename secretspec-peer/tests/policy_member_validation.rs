//! Conformance and validation tests for literal member-id policy rules (#42).
//!
//! Draft format 0 has no named-group op kind or expansion: policy entries are
//! matched literally against enrolled `member_id` values.

use secretspec_peer::bootstrap::{StoreBootstrap, write_bootstrap};
use secretspec_peer::policy::{PolicyRule, PolicyView, StorePolicy};
use secretspec_peer::sync::{RelayUri, pull_into, push_from, sync_both};
use secretspec_peer::types::{AdminBody, Hlc, InnerOp, OpKind, admin_policy_item};
use secretspec_peer::{
    ImportDisposition, ItemState, MemberRole, Replica, generate_device, seal_op,
};
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn admin_member_id(replica: &Replica) -> String {
    replica
        .list_members()
        .unwrap()
        .into_iter()
        .find(|m| m.key_id == replica.identity().key_id)
        .unwrap()
        .member_id
}

fn legacy_policy_op(replica: &Replica, policy: &StorePolicy) -> secretspec_peer::VerifiedOp {
    let item = admin_policy_item();
    seal_op(
        replica.store_id(),
        replica.identity(),
        InnerOp {
            kind: OpKind::PolicySet,
            item: item.clone(),
            parents: replica.heads_for_item(&item).unwrap(),
            frontier: replica.current_frontier().unwrap(),
            hlc: Hlc {
                wall_ms: 1_700_000_000_000,
                counter: 0,
                author_key_id: replica.identity().key_id.clone(),
            },
            value: None,
            author_key_id: replica.identity().key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body: Some(AdminBody {
                member_id: None,
                member_role: None,
                age_recipient: None,
                verifying_key: None,
                policy_blob: Some(policy.encode().unwrap()),
            }),
        },
        &[replica.identity().age_recipient()],
    )
    .unwrap()
}

fn peer_cmd(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_secretspec-peer"))
        .args(args)
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env_remove("SECRETSPEC_PEER_IDENTITY")
        .env_remove("SECRETSPEC_PEER_STORE")
        .env_remove("SECRETSPEC_PEER_RELAY")
        .output()
        .expect("run secretspec-peer")
}

#[test]
fn join_approve_policy_set_new_device_reads() {
    let dir = tempdir().unwrap();
    let relay_root = dir.path().join("relay");
    std::fs::create_dir_all(&relay_root).unwrap();
    let relay = RelayUri::Dir(relay_root);

    let admin_id = generate_device();
    let mut admin =
        Replica::init(dir.path().join("admin.db"), "plektra", admin_id.clone()).unwrap();
    write_bootstrap(
        &relay,
        &StoreBootstrap::from_admin("plektra", &admin_id.public()),
    )
    .unwrap();
    sync_both(&mut admin, &relay).unwrap();
    let admin_mid = admin_member_id(&admin);

    // Joiner creates an empty replica and pulls genesis.
    let bob_id = generate_device();
    let bob_mid = "github:bob".to_string();
    let mut bob =
        Replica::bootstrap_empty(dir.path().join("bob.db"), "plektra", bob_id.clone()).unwrap();
    bob.register_device(admin_id.public()).unwrap();
    pull_into(&mut bob, &relay).unwrap();

    // Admin approves bob as a member.
    admin
        .add_member(&bob_mid, MemberRole::Member, &bob_id.public())
        .unwrap();

    // Pilot group names are rejected fail-closed.
    let bad = StorePolicy {
        rules: vec![PolicyRule {
            profile: "dev".into(),
            readers: vec![
                "maintainers".into(),
                "contributors".into(),
                "ci-debug".into(),
            ],
            writers: vec!["maintainers".into()],
        }],
    };
    let err = admin.set_policy(&bad).unwrap_err().to_string();
    assert!(err.contains("maintainers"), "unexpected error: {err}");
    assert!(err.contains("contributors"), "unexpected error: {err}");
    assert!(err.contains("ci-debug"), "unexpected error: {err}");
    assert!(
        err.contains("named groups are not implemented"),
        "unexpected error: {err}"
    );
    assert!(matches!(
        admin.current_policy_view().unwrap(),
        PolicyView::Default
    ));

    // Enrolled literal member ids succeed.
    let good = StorePolicy {
        rules: vec![PolicyRule {
            profile: "dev".into(),
            readers: vec![admin_mid.clone(), bob_mid.clone()],
            writers: vec![admin_mid],
        }],
    };
    admin.set_policy(&good).unwrap();
    admin
        .put("plektra/dev/OPENAI_API_KEY", b"sk-test-123")
        .unwrap();
    push_from(&admin, &relay).unwrap();

    pull_into(&mut bob, &relay).unwrap();
    match bob.get("plektra/dev/OPENAI_API_KEY").unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"sk-test-123"),
        other => panic!("bob must decrypt item after policy+set, got {other:?}"),
    }
    assert!(bob.put("plektra/dev/OPENAI_API_KEY", b"nope").is_err());
}

#[test]
fn policy_change_does_not_reseal_reports_lag_until_reset() {
    let dir = tempdir().unwrap();
    let relay_root = dir.path().join("relay");
    std::fs::create_dir_all(&relay_root).unwrap();
    let relay = RelayUri::Dir(relay_root);

    let admin_id = generate_device();
    let mut admin =
        Replica::init(dir.path().join("admin.db"), "plektra", admin_id.clone()).unwrap();
    let admin_mid = admin_member_id(&admin);
    write_bootstrap(
        &relay,
        &StoreBootstrap::from_admin("plektra", &admin_id.public()),
    )
    .unwrap();

    // Write items before bob is enrolled and granted access.
    admin.put("plektra/dev/KEY", b"old-dev").unwrap();
    admin.put("plektra/prod/KEY", b"old-prod").unwrap();

    let bob_id = generate_device();
    let bob_mid = "github:bob".to_string();
    let mut bob =
        Replica::bootstrap_empty(dir.path().join("bob.db"), "plektra", bob_id.clone()).unwrap();
    bob.register_device(admin_id.public()).unwrap();
    admin
        .add_member(&bob_mid, MemberRole::Member, &bob_id.public())
        .unwrap();

    admin
        .set_policy(&StorePolicy {
            rules: vec![
                PolicyRule {
                    profile: "dev".into(),
                    readers: vec![admin_mid.clone(), bob_mid.clone()],
                    writers: vec![admin_mid.clone()],
                },
                PolicyRule {
                    profile: "prod".into(),
                    readers: vec![admin_mid.clone()],
                    writers: vec![admin_mid],
                },
            ],
        })
        .unwrap();
    sync_both(&mut admin, &relay).unwrap();
    pull_into(&mut bob, &relay).unwrap();

    // Old ciphertext was not sealed to bob.
    assert!(matches!(
        bob.get("plektra/dev/KEY").unwrap(),
        ItemState::Missing
    ));
    let lag_dev = admin.items_missing_recipients(Some("dev")).unwrap();
    assert_eq!(lag_dev.len(), 1);
    assert_eq!(lag_dev[0].0, "plektra/dev/KEY");
    assert_eq!(lag_dev[0].1, vec![bob_id.key_id.clone()]);
    assert!(
        admin
            .items_missing_recipients(Some("prod"))
            .unwrap()
            .is_empty()
    );

    // Re-setting re-seals to bob and clears lag.
    admin.put("plektra/dev/KEY", b"new-dev").unwrap();
    assert!(
        admin
            .items_missing_recipients(Some("dev"))
            .unwrap()
            .is_empty()
    );
    push_from(&admin, &relay).unwrap();
    pull_into(&mut bob, &relay).unwrap();
    match bob.get("plektra/dev/KEY").unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"new-dev"),
        other => panic!("expected bob to read re-sealed item, got {other:?}"),
    }
}

#[test]
fn wildcard_policy_lag_respects_exact_rule_shadowing() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let mut admin = Replica::init(dir.path().join("admin.db"), "plektra", admin_id).unwrap();
    let admin_mid = admin_member_id(&admin);
    let bob_id = generate_device();
    let bob_mid = "github:bob".to_string();
    admin
        .add_member(&bob_mid, MemberRole::Member, &bob_id.public())
        .unwrap();

    admin
        .set_policy(&StorePolicy {
            rules: vec![PolicyRule {
                profile: "dev".into(),
                readers: vec![admin_mid.clone()],
                writers: vec![admin_mid.clone()],
            }],
        })
        .unwrap();
    admin.put("plektra/dev/K1", b"dev-only").unwrap();
    admin.put("plektra/staging/K2", b"staging-val").unwrap();

    // Update wildcard to include bob; exact `dev` rule still shadows `*`.
    let mut policy = admin.current_policy().unwrap();
    policy.upsert_rule(PolicyRule {
        profile: "*".into(),
        readers: vec![admin_mid.clone(), bob_mid.clone()],
        writers: vec![admin_mid],
    });
    // dev is already sealed to admin only, staging was sealed to admin + bob
    // because staging had no rule before (default includes non-CI members).
    // Now add a third member charlie and set `*` to include charlie.
    let charlie_id = generate_device();
    let charlie_mid = "github:charlie".to_string();
    admin
        .add_member(&charlie_mid, MemberRole::Member, &charlie_id.public())
        .unwrap();
    policy.upsert_rule(PolicyRule {
        profile: "*".into(),
        readers: vec![bob_mid, charlie_mid],
        writers: vec![],
    });
    admin.set_policy(&policy).unwrap();

    let lag_star = admin.items_missing_recipients(Some("*")).unwrap();
    let items: Vec<_> = lag_star.iter().map(|(i, _)| i.as_str()).collect();
    assert_eq!(items, vec!["plektra/staging/K2"]);
}

#[test]
fn legacy_policy_remains_materialized_and_allows_unrelated_profile_updates() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let mut admin = Replica::init(dir.path().join("admin.db"), "plektra", admin_id).unwrap();
    let admin_mid = admin_member_id(&admin);
    let bob_id = generate_device();
    let bob_mid = "github:bob".to_string();
    admin
        .add_member(&bob_mid, MemberRole::Member, &bob_id.public())
        .unwrap();

    let legacy = StorePolicy {
        rules: vec![PolicyRule {
            profile: "dev".into(),
            readers: vec![
                "maintainers".into(),
                "contributors".into(),
                "ci-debug".into(),
            ],
            writers: vec!["maintainers".into()],
        }],
    };
    let legacy_op = legacy_policy_op(&admin, &legacy);
    assert_eq!(
        admin.import_verified(legacy_op).unwrap(),
        ImportDisposition::Applied
    );
    assert_eq!(admin.current_policy().unwrap(), legacy);

    let issues = admin.validate_policy_rule(&legacy.rules[0]).unwrap();
    assert_eq!(
        issues.unknown,
        vec!["ci-debug", "contributors", "maintainers"]
    );
    assert!(issues.inactive.is_empty());

    // Legacy policy still seals only to active admins (never widens silently).
    admin.put("plektra/dev/SECRET", b"admin-only").unwrap();
    let mut bob =
        Replica::bootstrap_empty(dir.path().join("bob.db"), "plektra", bob_id.clone()).unwrap();
    bob.register_device(admin.identity().public()).unwrap();
    for raw in admin.export_all_raw().unwrap() {
        let _ = bob.import_bytes(&raw);
    }
    assert!(matches!(
        bob.get("plektra/dev/SECRET").unwrap(),
        ItemState::Missing
    ));

    // Updating an unrelated profile succeeds while legacy `dev` is unchanged.
    let mut updated = admin.current_policy().unwrap();
    updated.upsert_rule(PolicyRule {
        profile: "prod".into(),
        readers: vec![admin_mid.clone(), bob_mid],
        writers: vec![admin_mid],
    });
    admin.set_policy(&updated).unwrap();

    // Modifying `dev` while leaving `maintainers` in place is rejected.
    let mut still_bad = admin.current_policy().unwrap();
    still_bad.upsert_rule(PolicyRule {
        profile: "dev".into(),
        readers: vec!["maintainers".into()],
        writers: vec![],
    });
    assert!(admin.set_policy(&still_bad).is_err());
}

#[test]
fn inactive_member_is_flagged_without_hard_error_and_gets_no_keys() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let mut admin = Replica::init(dir.path().join("admin.db"), "plektra", admin_id).unwrap();
    let admin_mid = admin_member_id(&admin);
    let bob_id = generate_device();
    let bob_mid = "github:bob".to_string();
    admin
        .add_member(&bob_mid, MemberRole::Member, &bob_id.public())
        .unwrap();
    admin.remove_member(&bob_mid).unwrap();

    let rule = PolicyRule {
        profile: "dev".into(),
        readers: vec![admin_mid.clone(), bob_mid.clone()],
        writers: vec![admin_mid],
    };
    let issues = admin.validate_policy_rule(&rule).unwrap();
    assert!(issues.unknown.is_empty());
    assert_eq!(issues.inactive, vec![bob_mid.clone()]);

    admin
        .set_policy(&StorePolicy { rules: vec![rule] })
        .unwrap();
    admin.put("plektra/dev/SECRET", b"post-revoke").unwrap();
    let mut bob =
        Replica::bootstrap_empty(dir.path().join("bob.db"), "plektra", bob_id.clone()).unwrap();
    bob.register_device(admin.identity().public()).unwrap();
    for raw in admin.export_all_raw().unwrap() {
        let _ = bob.import_bytes(&raw);
    }
    assert!(matches!(
        bob.get("plektra/dev/SECRET").unwrap(),
        ItemState::Missing
    ));
    assert!(
        admin
            .items_missing_recipients(Some("dev"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn policy_conflict_resolution_rejects_unknown_entries() {
    let dir = tempdir().unwrap();
    let a_id = generate_device();
    let b_id = generate_device();
    let a_path = dir.path().join("a.db");
    let b_path = dir.path().join("b.db");
    let mut a = Replica::init(&a_path, "plektra", a_id).unwrap();
    let b_pub = b_id.public();
    a.add_member("member:b", MemberRole::Admin, &b_pub).unwrap();
    std::fs::copy(&a_path, &b_path).unwrap();
    let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();
    for raw in a.export_all_raw().unwrap() {
        let _ = b.import_bytes(&raw);
    }
    let a_mid = admin_member_id(&a);

    let pa = a
        .set_policy(&StorePolicy {
            rules: vec![PolicyRule {
                profile: "dev".into(),
                readers: vec![a_mid.clone()],
                writers: vec![a_mid.clone()],
            }],
        })
        .unwrap();
    let pb = b
        .set_policy(&StorePolicy {
            rules: vec![PolicyRule {
                profile: "dev".into(),
                readers: vec!["member:b".into()],
                writers: vec!["member:b".into()],
            }],
        })
        .unwrap();
    a.import_bytes(&pb.raw).unwrap();
    b.import_bytes(&pa.raw).unwrap();

    assert!(matches!(
        a.current_policy_view().unwrap(),
        PolicyView::Conflict
    ));
    assert!(a.items_missing_recipients(None).unwrap().is_empty());

    let bad = StorePolicy {
        rules: vec![PolicyRule {
            profile: "dev".into(),
            readers: vec!["maintainers".into()],
            writers: vec![a_mid.clone()],
        }],
    };
    assert!(a.set_policy(&bad).is_err());

    let resolved = StorePolicy {
        rules: vec![PolicyRule {
            profile: "dev".into(),
            readers: vec![a_mid.clone(), "member:b".into()],
            writers: vec![a_mid, "member:b".into()],
        }],
    };
    a.set_policy(&resolved).unwrap();
    assert!(matches!(
        a.current_policy_view().unwrap(),
        PolicyView::Rules(_)
    ));
}

#[test]
fn cli_conformance_join_approve_policy_set_read_and_legacy_warnings() {
    let dir = tempdir().unwrap();
    let admin_home = dir.path().join("admin-home");
    let alice_home = dir.path().join("alice-home");
    let relay_dir = dir.path().join("relay");
    std::fs::create_dir_all(&admin_home).unwrap();
    std::fs::create_dir_all(&alice_home).unwrap();
    std::fs::create_dir_all(&relay_dir).unwrap();
    let relay_arg = format!("dir:{}", relay_dir.display());

    // init
    let out = peer_cmd(&admin_home, &["init", "plektra", "--relay", &relay_arg]);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // join
    let out = peer_cmd(
        &alice_home,
        &[
            "join",
            "plektra",
            "--relay",
            &relay_arg,
            "--as",
            "github:alice",
        ],
    );
    assert!(
        out.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // approve
    let out = peer_cmd(
        &admin_home,
        &["approve", "plektra", "github:alice", "--role", "member"],
    );
    assert!(
        out.status.success(),
        "approve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // discover admin member id from `members`
    let members_out = peer_cmd(&admin_home, &["members", "plektra"]);
    assert!(members_out.status.success());
    let members_stdout = String::from_utf8_lossy(&members_out.stdout);
    let admin_mid = members_stdout
        .lines()
        .find(|line| line.split('\t').nth(1) == Some("admin"))
        .unwrap()
        .split('\t')
        .next()
        .unwrap()
        .to_string();

    // Reject pilot group names.
    let bad = peer_cmd(
        &admin_home,
        &[
            "policy",
            "plektra",
            "--profile",
            "dev",
            "--readers",
            "maintainers,contributors,ci-debug",
            "--writers",
            "maintainers",
        ],
    );
    assert!(
        !bad.status.success(),
        "expected policy with group names to fail"
    );
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("maintainers"), "stderr: {bad_err}");
    assert!(bad_err.contains("contributors"), "stderr: {bad_err}");
    assert!(bad_err.contains("ci-debug"), "stderr: {bad_err}");

    // Reject trailing comma and whitespace typo.
    let bad_comma = peer_cmd(
        &admin_home,
        &[
            "policy",
            "plektra",
            "--profile",
            "dev",
            "--readers",
            "github:alice,",
            "--writers",
            &admin_mid,
        ],
    );
    assert!(!bad_comma.status.success());
    assert!(
        String::from_utf8_lossy(&bad_comma.stderr).contains("(empty)"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_comma.stderr)
    );

    let bad_space = peer_cmd(
        &admin_home,
        &[
            "policy",
            "plektra",
            "--profile",
            "dev",
            "--readers",
            &format!("{admin_mid}, github:alice"),
            "--writers",
            &admin_mid,
        ],
    );
    assert!(!bad_space.status.success());
    assert!(
        String::from_utf8_lossy(&bad_space.stderr).contains("\" github:alice\""),
        "stderr: {}",
        String::from_utf8_lossy(&bad_space.stderr)
    );

    // Reject incomplete flags.
    let partial = peer_cmd(
        &admin_home,
        &[
            "policy",
            "plektra",
            "--profile",
            "dev",
            "--readers",
            "github:alice",
        ],
    );
    assert!(!partial.status.success());

    // Write an item before policy update to verify re-seal messaging.
    let admin_db = admin_home.join(".local/share/secretspec-peer/plektra/replica.db");
    let admin_bundle = secretspec_peer::identity_store::load_identity(
        &admin_home.join(".local/share/secretspec-peer/plektra/identity.json"),
    )
    .unwrap();
    let alice_bundle = secretspec_peer::identity_store::load_identity(
        &alice_home.join(".local/share/secretspec-peer/plektra/identity.json"),
    )
    .unwrap();

    // Update policy with real member ids.
    let readers_arg = format!("{admin_mid},github:alice");
    let ok = peer_cmd(
        &admin_home,
        &[
            "policy",
            "plektra",
            "--profile",
            "dev",
            "--readers",
            &readers_arg,
            "--writers",
            &admin_mid,
        ],
    );
    assert!(
        ok.status.success(),
        "policy failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(
        ok_stdout.contains("do not re-seal existing items"),
        "stdout: {ok_stdout}"
    );

    // Write secret on admin store and sync via relay.
    {
        let mut admin = Replica::open(&admin_db, admin_bundle.to_identity().unwrap(), []).unwrap();
        admin.put("plektra/dev/TOKEN", b"tok-xyz").unwrap();
        push_from(&admin, &RelayUri::Dir(relay_dir.clone())).unwrap();
    }

    // Alice syncs via CLI and reads the value.
    let sync_out = peer_cmd(&alice_home, &["sync", "plektra"]);
    assert!(
        sync_out.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let alice_db = alice_home.join(".local/share/secretspec-peer/plektra/replica.db");
    {
        let alice = Replica::open(&alice_db, alice_bundle.to_identity().unwrap(), []).unwrap();
        match alice.get("plektra/dev/TOKEN").unwrap() {
            ItemState::Value { value, .. } => assert_eq!(value, b"tok-xyz"),
            other => panic!("alice must read TOKEN, got {other:?}"),
        }
    }

    // Policy show mode has no warnings on valid rules.
    let show = peer_cmd(&admin_home, &["policy", "plektra"]);
    assert!(show.status.success());
    assert!(
        String::from_utf8_lossy(&show.stderr).is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&show.stderr)
    );

    // Inject a legacy policy containing unknown group name + add pre-policy lag item.
    {
        let mut admin = Replica::open(&admin_db, admin_bundle.to_identity().unwrap(), []).unwrap();
        let bob = generate_device();
        admin
            .add_member("github:bob", MemberRole::Member, &bob.public())
            .unwrap();
        let legacy = StorePolicy {
            rules: vec![
                PolicyRule {
                    profile: "dev".into(),
                    readers: vec![admin_mid.clone(), "github:alice".into()],
                    writers: vec![admin_mid.clone()],
                },
                PolicyRule {
                    profile: "legacy".into(),
                    readers: vec!["maintainers".into()],
                    writers: vec!["maintainers".into()],
                },
            ],
        };
        let op = legacy_policy_op(&admin, &legacy);
        admin.import_verified(op).unwrap();
    }

    let show_legacy = peer_cmd(&admin_home, &["policy", "plektra"]);
    assert!(show_legacy.status.success());
    assert!(
        String::from_utf8_lossy(&show_legacy.stderr).contains("maintainers"),
        "stderr: {}",
        String::from_utf8_lossy(&show_legacy.stderr)
    );

    // Update dev to include github:bob; existing TOKEN must be flagged as lagging.
    let readers_with_bob = format!("{admin_mid},github:alice,github:bob");
    let upd = peer_cmd(
        &admin_home,
        &[
            "policy",
            "plektra",
            "--profile",
            "dev",
            "--readers",
            &readers_with_bob,
            "--writers",
            &admin_mid,
        ],
    );
    assert!(
        upd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&upd.stderr)
    );
    let upd_stdout = String::from_utf8_lossy(&upd.stdout);
    assert!(
        upd_stdout.contains("plektra/dev/TOKEN"),
        "stdout: {upd_stdout}"
    );

    let status_out = peer_cmd(&admin_home, &["status", "plektra"]);
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("policy-warning  profile=legacy  unknown=maintainers"),
        "status: {status_stdout}"
    );
    assert!(
        status_stdout.contains("recipient-lag  plektra/dev/TOKEN  missing 1 recipient key(s)"),
        "status: {status_stdout}"
    );
}

#[test]
fn set_policy_rejects_empty_control_char_and_duplicate_profiles() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let mut admin = Replica::init(dir.path().join("admin.db"), "plektra", admin_id).unwrap();
    let admin_mid = admin_member_id(&admin);

    // Baseline valid rule for "dev".
    let baseline = StorePolicy {
        rules: vec![PolicyRule {
            profile: "dev".into(),
            readers: vec![admin_mid.clone()],
            writers: vec![admin_mid.clone()],
        }],
    };
    admin.set_policy(&baseline).unwrap();

    // Empty profile rejected.
    let empty_profile = StorePolicy {
        rules: vec![PolicyRule {
            profile: "".into(),
            readers: vec![admin_mid.clone()],
            writers: vec![admin_mid.clone()],
        }],
    };
    let err = admin.set_policy(&empty_profile).unwrap_err().to_string();
    assert!(err.contains("(empty)"), "unexpected error: {err}");

    // Control characters in profile rejected.
    for bad in ["dev\nprod", "dev\rprod", "dev\tprod", "dev\x1b[31m"] {
        let policy = StorePolicy {
            rules: vec![PolicyRule {
                profile: bad.into(),
                readers: vec![admin_mid.clone()],
                writers: vec![admin_mid.clone()],
            }],
        };
        let err = admin.set_policy(&policy).unwrap_err().to_string();
        assert!(
            err.contains("control characters"),
            "expected control-char rejection for {bad:?}, got: {err}"
        );
    }

    // Duplicate profile rejected (even when one matches the existing rule).
    let duplicate = StorePolicy {
        rules: vec![
            PolicyRule {
                profile: "dev".into(),
                readers: vec![admin_mid.clone()],
                writers: vec![admin_mid.clone()],
            },
            PolicyRule {
                profile: "dev".into(),
                readers: vec![admin_mid.clone()],
                writers: vec![],
            },
        ],
    };
    let err = admin.set_policy(&duplicate).unwrap_err().to_string();
    assert!(
        err.contains("duplicate policy rule"),
        "expected duplicate rejection, got: {err}"
    );
}

#[test]
fn cli_status_and_policy_escape_control_chars_in_imported_policy() {
    let dir = tempdir().unwrap();
    let admin_home = dir.path().join("admin-home");
    let relay_dir = dir.path().join("relay");
    std::fs::create_dir_all(&admin_home).unwrap();
    std::fs::create_dir_all(&relay_dir).unwrap();
    let relay_arg = format!("dir:{}", relay_dir.display());

    let out = peer_cmd(&admin_home, &["init", "plektra", "--relay", &relay_arg]);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let store_dir = admin_home
        .join(".local")
        .join("share")
        .join("secretspec-peer")
        .join("plektra");
    let admin_db = store_dir.join("replica.db");
    let admin_bundle =
        secretspec_peer::identity_store::load_identity(&store_dir.join("identity.json")).unwrap();
    let bad_profile = "evil\nrecipient-lag  none\x1b[31m";
    let bad_member = "ghost\nrecipient-lag  none\x1b[31m";
    {
        let mut admin = Replica::open(&admin_db, admin_bundle.to_identity().unwrap(), []).unwrap();
        let legacy = StorePolicy {
            rules: vec![PolicyRule {
                profile: bad_profile.into(),
                readers: vec![bad_member.into()],
                writers: vec![bad_member.into()],
            }],
        };
        let op = legacy_policy_op(&admin, &legacy);
        admin.import_verified(op).unwrap();
    }

    let escaped_profile = format!("{bad_profile:?}");
    let escaped_member = format!("{bad_member:?}");

    let policy_out = peer_cmd(&admin_home, &["policy", "plektra"]);
    assert!(policy_out.status.success());
    let policy_stdout = String::from_utf8_lossy(&policy_out.stdout);
    let policy_stderr = String::from_utf8_lossy(&policy_out.stderr);
    assert!(!policy_stdout.contains('\x1b'), "stdout: {policy_stdout:?}");
    assert!(!policy_stderr.contains('\x1b'), "stderr: {policy_stderr:?}");
    assert!(
        policy_stdout.contains(&format!("profile={escaped_profile}")),
        "stdout: {policy_stdout}"
    );
    assert!(
        policy_stdout.contains(&format!("readers={escaped_member}")),
        "stdout: {policy_stdout}"
    );
    assert!(
        policy_stderr.contains(&escaped_profile) && policy_stderr.contains(&escaped_member),
        "stderr: {policy_stderr}"
    );
    assert!(
        !policy_stdout
            .lines()
            .any(|line| line.starts_with("recipient-lag")),
        "spoofed line in stdout: {policy_stdout}"
    );

    let status_out = peer_cmd(&admin_home, &["status", "plektra"]);
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    let status_stderr = String::from_utf8_lossy(&status_out.stderr);
    assert!(!status_stdout.contains('\x1b'), "stdout: {status_stdout:?}");
    assert!(!status_stderr.contains('\x1b'), "stderr: {status_stderr:?}");
    assert!(
        status_stdout.contains(&format!(
            "policy-warning  profile={escaped_profile}  unknown={escaped_member}"
        )),
        "status: {status_stdout}"
    );
    assert!(
        !status_stdout
            .lines()
            .any(|line| line.starts_with("recipient-lag")),
        "spoofed line in status stdout: {status_stdout}"
    );
}
