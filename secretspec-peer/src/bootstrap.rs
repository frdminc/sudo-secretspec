//! Relay-side store metadata so joiners can verify the genesis author.

use crate::error::{Error, Result};
use crate::identity::DevicePublic;
use crate::sync::RelayUri;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoreBootstrap {
    pub format: u8,
    pub store_id: String,
    pub genesis_key_id: String,
    pub genesis_age_recipient: String,
    pub genesis_verifying_key_hex: String,
}

impl StoreBootstrap {
    pub fn from_admin(store_id: &str, admin: &DevicePublic) -> Self {
        Self {
            format: 0,
            store_id: store_id.to_string(),
            genesis_key_id: admin.key_id.clone(),
            genesis_age_recipient: admin.age_recipient.clone(),
            genesis_verifying_key_hex: hex::encode(admin.verifying_key),
        }
    }

    pub fn genesis_public(&self) -> Result<DevicePublic> {
        let bytes = hex::decode(&self.genesis_verifying_key_hex)
            .map_err(|e| Error::crypto(format!("bad genesis key: {e}")))?;
        if bytes.len() != 32 {
            return Err(Error::crypto("genesis verifying key must be 32 bytes"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(DevicePublic {
            key_id: self.genesis_key_id.clone(),
            age_recipient: self.genesis_age_recipient.clone(),
            verifying_key: key,
        })
    }
}

pub fn write_bootstrap(relay: &RelayUri, bootstrap: &StoreBootstrap) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(bootstrap).map_err(|e| Error::msg(e.to_string()))?;
    match relay {
        RelayUri::Dir(root) => {
            std::fs::create_dir_all(root)?;
            std::fs::write(root.join("store.json"), bytes)?;
            Ok(())
        }
        RelayUri::Git(remote) => {
            let work = crate::git_relay::default_worktree(&bootstrap.store_id)?;
            crate::git_relay::prepare_worktree(remote, &work)?;
            std::fs::write(work.join("store.json"), bytes)?;
            let _ = std::process::Command::new("git")
                .args(["add", "store.json"])
                .current_dir(&work)
                .status();
            let _ = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=secretspec-peer",
                    "-c",
                    "user.email=secretspec-peer@localhost",
                    "commit",
                    "-m",
                    "secretspec-peer: store bootstrap",
                ])
                .current_dir(&work)
                .status();
            let _ = std::process::Command::new("git")
                .args(["push", "origin", "HEAD"])
                .current_dir(&work)
                .status();
            Ok(())
        }
    }
}

pub fn read_bootstrap(relay: &RelayUri, store_id: &str) -> Result<StoreBootstrap> {
    let path = match relay {
        RelayUri::Dir(root) => root.join("store.json"),
        RelayUri::Git(remote) => {
            let work = crate::git_relay::default_worktree(store_id)?;
            crate::git_relay::prepare_worktree(remote, &work)?;
            work.join("store.json")
        }
    };
    read_bootstrap_path(&path)
}

pub fn read_bootstrap_path(path: &Path) -> Result<StoreBootstrap> {
    let bytes =
        std::fs::read(path).map_err(|e| Error::msg(format!("read {}: {e}", path.display())))?;
    serde_json::from_slice(&bytes).map_err(|e| Error::msg(format!("bad store.json: {e}")))
}
