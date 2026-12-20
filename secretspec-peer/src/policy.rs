//! Per-profile reader/writer policy (admin DAG payload).

use crate::error::{Error, Result};
use crate::identity::KeyId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorePolicy {
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Profile name, or `*` for all profiles.
    pub profile: String,
    pub readers: Vec<String>,
    pub writers: Vec<String>,
}

/// Validation findings for member ids referenced by a policy rule.
///
/// Draft format 0 does not implement named groups: every entry in `readers` and
/// `writers` is matched literally against enrolled `member_id` values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyRuleIssues {
    /// Entries that do not match any known member id (active or inactive).
    pub unknown: Vec<String>,
    /// Entries that match a known member id that is currently inactive (revoked).
    pub inactive: Vec<String>,
}

impl PolicyRuleIssues {
    pub fn is_clean(&self) -> bool {
        self.unknown.is_empty() && self.inactive.is_empty()
    }

    pub fn has_unknown(&self) -> bool {
        !self.unknown.is_empty()
    }
}

/// Classify all `readers` and `writers` entries in `rule` against enrolled
/// active and inactive member ids. Results are deduplicated and sorted.
pub fn classify_rule_entries(
    rule: &PolicyRule,
    active_members: &BTreeSet<&str>,
    inactive_members: &BTreeSet<&str>,
) -> PolicyRuleIssues {
    let mut unknown = BTreeSet::new();
    let mut inactive = BTreeSet::new();
    for entry in rule.readers.iter().chain(rule.writers.iter()) {
        if active_members.contains(entry.as_str()) {
            continue;
        }
        if inactive_members.contains(entry.as_str()) {
            inactive.insert(entry.clone());
        } else {
            unknown.insert(entry.clone());
        }
    }
    PolicyRuleIssues {
        unknown: unknown.into_iter().collect(),
        inactive: inactive.into_iter().collect(),
    }
}

/// Format a policy entry for operator diagnostics so empty or whitespace-padded
/// mistakes are obvious.
pub fn format_policy_entry(entry: &str) -> String {
    if entry.is_empty() {
        "(empty)".to_string()
    } else if entry.trim() != entry
        || entry
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ',')
    {
        format!("{entry:?}")
    } else {
        entry.to_string()
    }
}

/// Materialized policy view for authorization / recipient selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyView {
    /// No policy_set yet: ordinary members may read/write; CI needs an explicit grant.
    Default,
    Rules(StorePolicy),
    /// Concurrent `policy_set` heads — fail closed until resolved.
    Conflict,
}

impl StorePolicy {
    pub fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| Error::msg(format!("encode policy: {e}")))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(bytes).map_err(|e| Error::msg(format!("decode policy: {e}")))
    }

    pub fn rule_for_profile(&self, profile: &str) -> Option<&PolicyRule> {
        self.rules
            .iter()
            .find(|r| r.profile == profile)
            .or_else(|| self.rules.iter().find(|r| r.profile == "*"))
    }

    /// Exact profile rule only (never falls back to `*`).
    pub fn exact_rule(&self, profile: &str) -> Option<&PolicyRule> {
        self.rules.iter().find(|r| r.profile == profile)
    }

    pub fn upsert_rule(&mut self, rule: PolicyRule) {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.profile == rule.profile) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        self.rules.sort_by(|a, b| a.profile.cmp(&b.profile));
    }
}

/// Split `{project}/{profile}/{key}` (or `_admin/...`).
pub fn split_item(item: &str) -> Option<(&str, &str, &str)> {
    let mut parts = item.splitn(3, '/');
    let project = parts.next()?;
    let profile = parts.next()?;
    let key = parts.next()?;
    if project.is_empty() || profile.is_empty() || key.is_empty() {
        return None;
    }
    Some((project, profile, key))
}

/// Encode recipient key ids into the clear `recipients_epoch` field so imports
/// can reconstruct rotation debt without decrypting.
pub fn encode_recipients_epoch(key_ids: &[KeyId]) -> String {
    let mut ids = key_ids.to_vec();
    ids.sort();
    ids.dedup();
    format!("keys:{}", ids.join(","))
}

pub fn parse_recipients_epoch(epoch: &str) -> Option<Vec<KeyId>> {
    let rest = epoch.strip_prefix("keys:")?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    Some(
        rest.split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_rule_entries_partitions_active_inactive_unknown() {
        let active: BTreeSet<&str> = ["member:alice", "ci:nightly"].into_iter().collect();
        let inactive: BTreeSet<&str> = ["member:revoked"].into_iter().collect();
        let rule = PolicyRule {
            profile: "dev".into(),
            readers: vec![
                "member:alice".into(),
                "maintainers".into(),
                "member:revoked".into(),
                "ci:nightly".into(),
                "maintainers".into(),
            ],
            writers: vec!["maintainers".into(), "contributors".into(), "".into()],
        };
        let issues = classify_rule_entries(&rule, &active, &inactive);
        assert_eq!(issues.unknown, vec!["", "contributors", "maintainers"]);
        assert_eq!(issues.inactive, vec!["member:revoked"]);
        assert!(issues.has_unknown());
        assert!(!issues.is_clean());
    }

    #[test]
    fn format_policy_entry_highlights_blank_and_whitespace() {
        assert_eq!(format_policy_entry(""), "(empty)");
        assert_eq!(format_policy_entry(" member:alice"), "\" member:alice\"");
        assert_eq!(format_policy_entry("github:alice"), "github:alice");
        assert_eq!(
            format_policy_entry("ghost\nrecipient-lag  none"),
            "\"ghost\\nrecipient-lag  none\""
        );
        assert_eq!(format_policy_entry("ghost\rspoof"), "\"ghost\\rspoof\"");
        assert_eq!(format_policy_entry("a\tb"), "\"a\\tb\"");
        assert_eq!(format_policy_entry("a\x1b[31mb"), "\"a\\u{1b}[31mb\"");
        assert_eq!(format_policy_entry("a,b"), "\"a,b\"");
    }
}
