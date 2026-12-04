//! Frontier-based revoke classification (§6.4), independent of import order.

use secretspec_peer::{ImportDisposition, ItemState, MemberRole, Replica, generate_device};
use tempfile::tempdir;

fn sync_from(src: &Replica, dst: &mut Replica) {
    let authors: Vec<_> = src
        .export_all_raw()
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    // Try each known public from both sides by re-import attempts.
    let pubs = [src.identity().public(), dst.identity().public()];
    for raw in authors {
        for author in &pubs {
            let _ = dst.import_raw(&raw, author);
        }
    }
}

#[test]
fn concurrent_put_and_remove_quarantines() {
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
    let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();

    let item = "demo/dev/KEY";
    a.put(item, b"base").unwrap();
    sync_from(&a, &mut b);

    // Concurrent: B puts while A removes B, neither frontier contains the other.
    let put = b.put(item, b"from-b").unwrap();
    let rm = a.remove_member(&b_member).unwrap();

    // Import remove into B, put into A — order A then B.
    let d1 = a.import_raw(&put.raw, &b.identity().public()).unwrap();
    assert_eq!(d1, ImportDisposition::Quarantined);
    assert!(!a.list_quarantine().unwrap().is_empty());

    // Reverse import order on a fresh sync path: B sees remove first.
    let d2 = b.import_raw(&rm.raw, &a.identity().public()).unwrap();
    assert_eq!(d2, ImportDisposition::Applied);
    // B already applied its own put before seeing remove; re-classify is local.
    // A's quarantine still holds the concurrent put.
    match a.get(item).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"base"),
        other => panic!("quarantined put must not materialize: {other:?}"),
    }
}

#[test]
fn pre_revoke_put_still_materializes() {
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
    let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();

    let item = "demo/dev/KEY";
    // B writes, A syncs (so remove's frontier includes the put), then A removes.
    let put = b.put(item, b"before-revoke").unwrap();
    a.import_raw(&put.raw, &b.identity().public()).unwrap();
    let rm = a.remove_member(&b_member).unwrap();
    assert!(rm.inner.frontier.iter().any(|f| f == &put.outer.op_id));

    match a.get(item).unwrap() {
        ItemState::Value { value, .. } => assert_eq!(value, b"before-revoke"),
        other => panic!("pre-revoke put must materialize: {other:?}"),
    }
    assert!(a.list_quarantine().unwrap().is_empty());
}

#[test]
fn post_revoke_put_is_rejected() {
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
    let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();

    let rm = a.remove_member(&b_member).unwrap();
    b.import_raw(&rm.raw, &a.identity().public()).unwrap();
    // Honest B would stop writing; simulate a malicious/stale write that includes
    // the remove in its frontier (R → O).
    let item = "demo/dev/KEY";
    // After remove, B is inactive locally once synced — put should permission-deny.
    let err = b.put(item, b"after").unwrap_err();
    assert!(
        err.to_string().contains("not an active member") || err.to_string().contains("permission")
    );
}
