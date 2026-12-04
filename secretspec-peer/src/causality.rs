//! Store-wide happened-before using same-item parents and frontiers (§6.4).

use std::collections::{HashMap, HashSet};

/// Classification of item op O vs member_remove R for the same member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeRelation {
    /// O → R: pre-revoke; materialize normally.
    PreRevoke,
    /// R → O: post-revoke; reject.
    PostRevoke,
    /// Incomparable: quarantine.
    Concurrent,
}

#[derive(Clone, Debug, Default)]
pub struct OpMeta {
    pub item: String,
    pub parents: Vec<String>,
    pub frontier: Vec<String>,
}

/// Returns true if `ancestor` happened before `descendant` under §6.4.
pub fn happened_before(ancestor: &str, descendant: &str, ops: &HashMap<String, OpMeta>) -> bool {
    if ancestor == descendant {
        return false;
    }
    let Some(desc) = ops.get(descendant) else {
        return false;
    };
    // Cross-DAG: ancestor equals some frontier id, or is ancestor of a frontier id.
    for fid in &desc.frontier {
        if fid == ancestor || same_item_ancestor(ancestor, fid, ops) {
            return true;
        }
    }
    // Same item: walk parents.
    same_item_ancestor(ancestor, descendant, ops)
}

fn same_item_ancestor(ancestor: &str, node: &str, ops: &HashMap<String, OpMeta>) -> bool {
    let mut stack = vec![node.to_string()];
    let mut seen = HashSet::new();
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        let Some(meta) = ops.get(&current) else {
            continue;
        };
        for parent in &meta.parents {
            if parent == ancestor {
                return true;
            }
            stack.push(parent.clone());
        }
    }
    false
}

pub fn classify_revoke(
    item_op: &str,
    remove_op: &str,
    ops: &HashMap<String, OpMeta>,
) -> RevokeRelation {
    let o_before_r = happened_before(item_op, remove_op, ops);
    let r_before_o = happened_before(remove_op, item_op, ops);
    match (o_before_r, r_before_o) {
        (true, false) => RevokeRelation::PreRevoke,
        (false, true) => RevokeRelation::PostRevoke,
        _ => RevokeRelation::Concurrent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(item: &str, parents: &[&str], frontier: &[&str]) -> OpMeta {
        OpMeta {
            item: item.into(),
            parents: parents.iter().map(|s| (*s).to_string()).collect(),
            frontier: frontier.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn same_item_ancestry() {
        let mut ops = HashMap::new();
        ops.insert("a".into(), meta("k", &[], &[]));
        ops.insert("b".into(), meta("k", &["a"], &["a"]));
        assert!(happened_before("a", "b", &ops));
        assert!(!happened_before("b", "a", &ops));
    }

    #[test]
    fn cross_dag_via_frontier() {
        let mut ops = HashMap::new();
        ops.insert("put1".into(), meta("item", &[], &[]));
        ops.insert("rm".into(), meta("_admin/members/m", &[], &["put1"]));
        ops.insert("put2".into(), meta("item", &["put1"], &["rm"]));
        assert_eq!(
            classify_revoke("put1", "rm", &ops),
            RevokeRelation::PreRevoke
        );
        assert_eq!(
            classify_revoke("put2", "rm", &ops),
            RevokeRelation::PostRevoke
        );
    }

    #[test]
    fn concurrent_when_neither() {
        let mut ops = HashMap::new();
        ops.insert("put".into(), meta("item", &[], &[]));
        ops.insert("rm".into(), meta("_admin/members/m", &[], &[]));
        assert_eq!(
            classify_revoke("put", "rm", &ops),
            RevokeRelation::Concurrent
        );
    }
}
