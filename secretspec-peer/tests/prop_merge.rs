//! Property tests: convergence, no lost concurrent values, order independence.

use proptest::prelude::*;
use secretspec_peer::{ItemState, MemberRole, Replica, generate_device};
use std::collections::BTreeSet;
use tempfile::tempdir;

fn exchange(a: &mut Replica, b: &mut Replica) {
    let a_ops = a.export_all_raw().unwrap();
    let b_ops = b.export_all_raw().unwrap();
    let pubs = [a.identity().public(), b.identity().public()];
    for raw in a_ops.iter().chain(b_ops.iter()) {
        for author in &pubs {
            let _ = a.import_raw(raw, author);
            let _ = b.import_raw(raw, author);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn shuffled_delivery_converges_and_keeps_concurrent_values(
        seed in 0u64..10_000,
        a_first in any::<bool>(),
    ) {
        let _ = seed;
        let dir = tempdir().unwrap();
        let a_id = generate_device();
        let b_id = generate_device();
        let a_path = dir.path().join("a.db");
        let b_path = dir.path().join("b.db");
        let mut a = Replica::init(&a_path, "store", a_id).unwrap();
        let b_pub = b_id.public();
        a.add_member(
            &format!("member:{}", &b_pub.key_id[..16]),
            MemberRole::Member,
            &b_pub,
        )
        .unwrap();
        std::fs::copy(&a_path, &b_path).unwrap();
        let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();

        let item = "p/default/K";
        a.put(item, b"base").unwrap();
        exchange(&mut a, &mut b);

        let op_a = a.put(item, b"A").unwrap();
        let op_b = b.put(item, b"B").unwrap();

        if a_first {
            b.import_raw(&op_a.raw, &a.identity().public()).unwrap();
            a.import_raw(&op_b.raw, &b.identity().public()).unwrap();
        } else {
            a.import_raw(&op_b.raw, &b.identity().public()).unwrap();
            b.import_raw(&op_a.raw, &a.identity().public()).unwrap();
        }

        for r in [&a, &b] {
            match r.get(item).unwrap() {
                ItemState::Conflict { heads } => {
                    let values: BTreeSet<_> = heads
                        .iter()
                        .filter_map(|h| h.value.clone())
                        .collect();
                    prop_assert!(values.contains(&b"A".to_vec()));
                    prop_assert!(values.contains(&b"B".to_vec()));
                    prop_assert_eq!(heads.len(), 2);
                }
                other => prop_assert!(false, "expected conflict, got {other:?}"),
            }
        }
    }
}
