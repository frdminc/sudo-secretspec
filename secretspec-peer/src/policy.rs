//! Per-profile reader/writer policy (admin DAG payload).

use crate::error::{Error, Result};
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
