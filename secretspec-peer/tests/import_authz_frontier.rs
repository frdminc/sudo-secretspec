//! Import authorization, frontier buffering, reclassify-on-remove, parent-dir hygiene.

use secretspec_peer::types::{AdminBody, Hlc, InnerOp};
use secretspec_peer::{
    DevicePublic, ImportDisposition, ItemState, MemberRole, OpKind, Replica, generate_device,
    seal_op,
};
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;

#[test]
fn non_admin_cannot_import_member_add_granting_admin() {
    let dir = tempdir().unwrap();
    let a_id = generate_device();
    let b_id = generate_device();
    let a_path = dir.path().join("a.db");
    let b_path = dir.path().join("b.db");
    let mut a = Replica::init(&a_path, "plektra", a_id).unwrap();
    let b_pub = b_id.public();
    let b_member = format!("member:{}", &b_pub.key_id[..16]);
    a.add_member(&b_member, MemberRole::Member, &b_pub).unwrap();
    std::fs::copy(&a_path, &b_path).unwrap();
    let b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub.clone()]).unwrap();

    let forged = seal_op(
        "plektra",
        b.identity(),
        InnerOp {
            kind: OpKind::MemberAdd,
            item: format!("_admin/members/{b_member}"),
            parents: b
                .heads_for_item(&format!("_admin/members/{b_member}"))
                .unwrap(),
            frontier: b.current_frontier().unwrap(),
            hlc: Hlc {
                wall_ms: 99,
                counter: 0,
                author_key_id: b.identity().key_id.clone(),
            },
            value: None,
            author_key_id: b.identity().key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body: Some(AdminBody {
                member_id: Some(b_member.clone()),
                member_role: Some("admin".into()),
                age_recipient: Some(b_pub.age_recipient.clone()),
                verifying_key: Some(b_pub.verifying_key),
                policy_blob: None,
            }),
        },
        &[b.identity().age_recipient()],
    )
    .unwrap();

    let d = a.import_raw(&forged.raw, &b.identity().public()).unwrap();
    assert_eq!(d, ImportDisposition::RejectedUnauthorized);
}

#[test]
fn ci_member_put_import_rejected() {
    let dir = tempdir().unwrap();
    let a_id = generate_device();
    let ci_id = generate_device();
    let a_path = dir.path().join("a.db");
    let ci_path = dir.path().join("ci.db");
    let mut a = Replica::init(&a_path, "plektra", a_id).unwrap();
    let ci_pub = ci_id.public();
    let ci_member = format!("member:{}", &ci_pub.key_id[..16]);
    a.add_member(&ci_member, MemberRole::Ci, &ci_pub).unwrap();
    std::fs::copy(&a_path, &ci_path).unwrap();
    let mut ci = Replica::open(&ci_path, ci_id, [a.identity().public(), ci_pub.clone()]).unwrap();

    assert!(ci.put("demo/dev/K", b"nope").is_err());

    let forged = seal_op(
        "plektra",
        ci.identity(),
        InnerOp {
            kind: OpKind::Put,
            item: "demo/dev/K".into(),
            parents: vec![],
            frontier: ci.current_frontier().unwrap(),
            hlc: Hlc {
                wall_ms: 1,
                counter: 0,
                author_key_id: ci.identity().key_id.clone(),
            },
            value: Some(b"nope".to_vec()),
            author_key_id: ci.identity().key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body: None,
        },
        &[ci.identity().age_recipient(), a.identity().age_recipient()],
    )
    .unwrap();
    let d = a.import_raw(&forged.raw, &ci.identity().public()).unwrap();
    assert_eq!(d, ImportDisposition::RejectedUnauthorized);
}

#[test]
fn shuffled_remove_before_frontier_deps_buffers_then_applies() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let writer_id = generate_device();
    let admin_path = dir.path().join("a.db");
    let writer_path = dir.path().join("w.db");
    let recv_path = dir.path().join("r.db");

    let mut admin = Replica::init(&admin_path, "plektra", admin_id.clone()).unwrap();
    let writer_pub = writer_id.public();
    let writer_member = format!("member:{}", &writer_pub.key_id[..16]);
    admin
        .add_member(&writer_member, MemberRole::Member, &writer_pub)
        .unwrap();
    std::fs::copy(&admin_path, &writer_path).unwrap();
    std::fs::copy(&admin_path, &recv_path).unwrap();

    let mut writer = Replica::open(
        &writer_path,
        writer_id,
        [admin.identity().public(), writer_pub.clone()],
    )
    .unwrap();
    let mut recv = Replica::open(
        &recv_path,
        admin_id,
        [admin.identity().public(), writer_pub],
    )
    .unwrap();

    let item = "demo/dev/KEY";
    let o1 = writer.put(item, b"one").unwrap();
    let o2 = writer.put(item, b"two").unwrap();
    admin.import_bytes(&o1.raw).unwrap();
    admin.import_bytes(&o2.raw).unwrap();
    let rm = admin.remove_member(&writer_member).unwrap();
    assert!(rm.inner.frontier.iter().any(|f| f == &o2.outer.op_id));

    // Bad order on membership-only receiver: remove first (frontier names o2).
    let d_rm = recv.import_bytes(&rm.raw).unwrap();
    assert_eq!(d_rm, ImportDisposition::Buffered);

    let d1 = recv.import_bytes(&o1.raw).unwrap();
    assert_eq!(d1, ImportDisposition::Applied);

    // Importing o2 should unblock the buffered remove and keep pre-revoke materialization.
    let d2 = recv.import_bytes(&o2.raw).unwrap();
    assert_eq!(d2, ImportDisposition::Applied);

    match recv.get(item).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"two"),
        other => panic!("pre-revoke chain must materialize, got {other:?}"),
    }
    // Remove should have drained from buffer.
    assert!(
        recv.export_all_raw()
            .unwrap()
            .iter()
            .any(|raw| raw == &rm.raw)
    );
}

#[test]
fn remove_reclassifies_already_applied_concurrent_put() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let writer_id = generate_device();
    let admin_path = dir.path().join("a.db");
    let writer_path = dir.path().join("w.db");

    let mut admin = Replica::init(&admin_path, "plektra", admin_id).unwrap();
    let writer_pub = writer_id.public();
    let writer_member = format!("member:{}", &writer_pub.key_id[..16]);
    admin
        .add_member(&writer_member, MemberRole::Member, &writer_pub)
        .unwrap();
    std::fs::copy(&admin_path, &writer_path).unwrap();
    let mut writer = Replica::open(
        &writer_path,
        writer_id,
        [admin.identity().public(), writer_pub],
    )
    .unwrap();

    let item = "demo/dev/KEY";
    admin.put(item, b"base").unwrap();
    writer
        .import_bytes(&admin.export_all_raw().unwrap().last().unwrap())
        .ok();
    // Sync base properly:
    for raw in admin.export_all_raw().unwrap() {
        let _ = writer.import_bytes(&raw);
    }

    // Concurrent: writer puts without remove in frontier; admin removes without put in frontier.
    let put = writer.put(item, b"from-writer").unwrap();
    let rm = admin.remove_member(&writer_member).unwrap();
    assert!(!rm.inner.frontier.iter().any(|f| f == &put.outer.op_id));
    assert!(!put.inner.frontier.iter().any(|f| f == &rm.outer.op_id));

    // Writer applies its put first, then sees remove → must reclassify to quarantine.
    let d = writer.import_bytes(&rm.raw).unwrap();
    assert_eq!(d, ImportDisposition::Applied);
    assert!(
        !writer.list_quarantine().unwrap().is_empty(),
        "concurrent put must be quarantined after remove arrives"
    );
    match writer.get(item).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"base"),
        other => panic!("quarantined put must not win: {other:?}"),
    }
}

#[test]
fn historical_device_key_verifies_late_pre_revoke_put() {
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let writer_id = generate_device();
    let mut admin = Replica::init(dir.path().join("a.db"), "plektra", admin_id).unwrap();
    let writer_pub = writer_id.public();
    let writer_member = format!("member:{}", &writer_pub.key_id[..16]);
    admin
        .add_member(&writer_member, MemberRole::Member, &writer_pub)
        .unwrap();
    std::fs::copy(dir.path().join("a.db"), dir.path().join("w.db")).unwrap();
    let mut writer = Replica::open(
        dir.path().join("w.db"),
        writer_id,
        [admin.identity().public(), writer_pub.clone()],
    )
    .unwrap();

    let item = "demo/dev/KEY";
    let put = writer.put(item, b"before").unwrap();
    admin.import_bytes(&put.raw).unwrap();
    admin.remove_member(&writer_member).unwrap();
    assert!(admin.has_device_key(&writer_pub.key_id).unwrap());

    // Late delivery of the same put (duplicate) still verifies via historical key.
    let d = admin.import_bytes(&put.raw).unwrap();
    assert_eq!(d, ImportDisposition::Duplicate);
    match admin.get(item).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"before"),
        other => panic!("pre-revoke put must remain: {other:?}"),
    }
}

#[test]
fn init_does_not_chmod_existing_parent() {
    let dir = tempdir().unwrap();
    let parent = dir.path().join("shared");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let before = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
    assert_eq!(before, 0o755);
    let _r = Replica::init(parent.join("replica.db"), "plektra", generate_device()).unwrap();
    let after = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
    assert_eq!(after, 0o755, "pre-existing parent must keep its mode");
}

#[test]
fn readd_same_member_id_does_not_bypass_old_key_revoke() {
    // High #2: after remove + re-add with a new device under the same member_id,
    // the old key's post-revoke put must still classify (reject), not materialize.
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let old_id = generate_device();
    let new_id = generate_device();
    let mut admin = Replica::init(dir.path().join("a.db"), "plektra", admin_id).unwrap();
    let old_pub = old_id.public();
    let member = "member:stable-id".to_string();
    admin
        .add_member(&member, MemberRole::Member, &old_pub)
        .unwrap();
    std::fs::copy(dir.path().join("a.db"), dir.path().join("old.db")).unwrap();
    let mut old = Replica::open(
        dir.path().join("old.db"),
        old_id,
        [admin.identity().public(), old_pub.clone()],
    )
    .unwrap();

    let item = "demo/dev/KEY";
    admin.put(item, b"base").unwrap();
    for raw in admin.export_all_raw().unwrap() {
        let _ = old.import_bytes(&raw);
    }

    // Concurrent-ish: old writes after admin already removed in its view? Force
    // post-revoke: sync remove into old first, then forge a put with empty
    // frontier that claims to be after remove via frontier containing remove.
    let rm = admin.remove_member(&member).unwrap();
    old.import_bytes(&rm.raw).unwrap();

    let post = seal_op(
        "plektra",
        old.identity(),
        InnerOp {
            kind: OpKind::Put,
            item: item.into(),
            parents: old.heads_for_item(item).unwrap(),
            frontier: {
                let mut f = old.current_frontier().unwrap();
                if !f.iter().any(|x| x == &rm.outer.op_id) {
                    f.push(rm.outer.op_id.clone());
                }
                f
            },
            hlc: Hlc {
                wall_ms: 9_999,
                counter: 0,
                author_key_id: old.identity().key_id.clone(),
            },
            value: Some(b"after-revoke".to_vec()),
            author_key_id: old.identity().key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body: None,
        },
        &[
            old.identity().age_recipient(),
            admin.identity().age_recipient(),
        ],
    )
    .unwrap();

    // Re-add under same member_id with a new key (overwrites members.key_id).
    let new_pub = new_id.public();
    admin
        .add_member(&member, MemberRole::Member, &new_pub)
        .unwrap();
    assert!(admin.member_is_active(&member).unwrap());
    assert_ne!(
        admin.member_id_for_key(&old_pub.key_id).unwrap(),
        None,
        "old key remains historically bound"
    );

    let d = admin.import_raw(&post.raw, &old_pub).unwrap();
    assert_eq!(d, ImportDisposition::RejectedPostRevoke);
    match admin.get(item).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"base"),
        other => panic!("post-revoke put must not materialize: {other:?}"),
    }
}

#[test]
fn import_raw_rejects_unbound_device_public() {
    // High #3: key_id must be the fingerprint of verifying_key.
    let dir = tempdir().unwrap();
    let admin_id = generate_device();
    let writer_id = generate_device();
    let mut admin = Replica::init(dir.path().join("a.db"), "plektra", admin_id).unwrap();
    let writer_pub = writer_id.public();
    let member = format!("member:{}", &writer_pub.key_id[..16]);
    admin
        .add_member(&member, MemberRole::Member, &writer_pub)
        .unwrap();
    std::fs::copy(dir.path().join("a.db"), dir.path().join("w.db")).unwrap();
    let mut writer = Replica::open(
        dir.path().join("w.db"),
        writer_id,
        [admin.identity().public(), writer_pub.clone()],
    )
    .unwrap();
    let put = writer.put("demo/dev/K", b"x").unwrap();

    let attacker = generate_device();
    let forged = DevicePublic {
        key_id: writer_pub.key_id.clone(), // claim victim id
        age_recipient: attacker.public().age_recipient,
        verifying_key: attacker.public().verifying_key,
    };
    let err = admin.import_raw(&put.raw, &forged).unwrap_err();
    assert!(
        err.to_string().contains("fingerprint"),
        "expected fingerprint mismatch, got {err}"
    );
}

#[test]
fn concurrent_membership_does_not_last_writer_win() {
    // High #4: concurrent add+remove → both replicas agree (inactive), not LWW.
    let dir = tempdir().unwrap();
    let a_id = generate_device();
    let b_id = generate_device();
    let mut a = Replica::init(dir.path().join("a.db"), "plektra", a_id.clone()).unwrap();
    let b_pub = b_id.public();
    // B is also admin so it can remove concurrently.
    a.add_member("member:b", MemberRole::Admin, &b_pub).unwrap();
    std::fs::copy(dir.path().join("a.db"), dir.path().join("b.db")).unwrap();
    let mut b = Replica::open(
        dir.path().join("b.db"),
        b_id,
        [a.identity().public(), b_pub.clone()],
    )
    .unwrap();

    let c_id = generate_device();
    let c_pub = c_id.public();
    let add = a
        .add_member("member:c", MemberRole::Member, &c_pub)
        .unwrap();
    // B removes C without seeing the add in its frontier (concurrent).
    // Craft remove with empty/parents from B's view before importing add.
    let rm = b.remove_member("member:c");
    // C was never added on B — remove_member still creates the remove op on the
    // admin item (parents may be empty).
    let rm = rm.unwrap();
    assert!(!rm.inner.frontier.iter().any(|f| f == &add.outer.op_id));
    assert!(!add.inner.frontier.iter().any(|f| f == &rm.outer.op_id));

    a.import_bytes(&rm.raw).unwrap();
    b.import_bytes(&add.raw).unwrap();

    assert!(
        !a.member_is_active("member:c").unwrap(),
        "A must not LWW-activate on concurrent membership"
    );
    assert!(
        !b.member_is_active("member:c").unwrap(),
        "B must not LWW-activate on concurrent membership"
    );
    assert_eq!(
        a.heads_for_item("_admin/members/member:c").unwrap().len(),
        2
    );
    assert_eq!(
        b.heads_for_item("_admin/members/member:c").unwrap().len(),
        2
    );
}
