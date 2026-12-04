//! Import authorization, frontier buffering, reclassify-on-remove, parent-dir hygiene.

use secretspec_peer::types::{AdminBody, Hlc, InnerOp};
use secretspec_peer::{
    generate_device, ImportDisposition, ItemState, MemberRole, OpKind, Replica, seal_op,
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
    assert!(recv
        .export_all_raw()
        .unwrap()
        .iter()
        .any(|raw| raw == &rm.raw));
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
    writer.import_bytes(&admin.export_all_raw().unwrap().last().unwrap()).ok();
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
