//! Per-profile reader/writer policy (admin DAG payload).

use crate::error::{Error, Result};
use crate::identity::KeyId;
use serde::{Deserialize, Serialize};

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
