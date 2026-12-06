//! Persist device identities and CI identity bundles.

use crate::error::{Error, Result};
use crate::identity::{
    DeviceIdentity, DevicePublic, generate_device, verify_signature, verifying_key_from_bytes,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const CI_IDENTITY_ENV: &str = "SECRETSPEC_PEER_IDENTITY";
/// Relay URI for CI bootstrap (`dir:…` or `git:…`). Must be listed in the
/// providers.d claim `environment` so the provider child process can see it.
pub const CI_RELAY_ENV: &str = "SECRETSPEC_PEER_RELAY";
pub const CI_STORE_ENV: &str = "SECRETSPEC_PEER_STORE";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityBundle {
    pub format: u8,
    pub key_id: String,
    pub age_secret: String,
    pub signing_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Store id for CI bundles so a fresh runner can resolve the store without
    /// an on-disk replica. Older bundles omit this; set `SECRETSPEC_PEER_STORE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
}

impl IdentityBundle {
    pub fn from_identity(
        identity: &DeviceIdentity,
        member_id: Option<&str>,
        role: Option<&str>,
    ) -> Self {
        Self::from_identity_for_store(identity, member_id, role, None)
    }

    pub fn from_identity_for_store(
        identity: &DeviceIdentity,
        member_id: Option<&str>,
        role: Option<&str>,
        store_id: Option<&str>,
    ) -> Self {
        Self {
            format: 0,
            key_id: identity.key_id.clone(),
            age_secret: identity.age_secret_bech32().to_string(),
            signing_key_hex: hex::encode(identity.signing_key_bytes()),
            member_id: member_id.map(str::to_string),
            role: role.map(str::to_string),
            store_id: store_id.map(str::to_string),
        }
    }

    pub fn to_identity(&self) -> Result<DeviceIdentity> {
        if self.format != 0 {
            return Err(Error::msg(format!(
                "unsupported identity bundle format {}",
                self.format
            )));
        }
        let bytes = hex::decode(&self.signing_key_hex)
            .map_err(|e| Error::crypto(format!("bad signing key hex: {e}")))?;
        if bytes.len() != 32 {
            return Err(Error::crypto("signing key must be 32 bytes"));
        }
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&bytes);
        let identity =
            DeviceIdentity::from_parts(self.age_secret.clone(), SigningKey::from_bytes(&sk));
        if identity.key_id != self.key_id {
            return Err(Error::msg(
                "identity bundle key_id does not match signing key",
            ));
        }
        Ok(identity)
    }

    pub fn encode_env(&self) -> Result<String> {
        let json = serde_json::to_vec(self).map_err(|e| Error::msg(e.to_string()))?;
        Ok(base64_encode(&json))
    }

    pub fn decode_env(value: &str) -> Result<Self> {
        let bytes = base64_decode(value.trim())?;
        serde_json::from_slice(&bytes).map_err(|e| Error::msg(format!("bad identity JSON: {e}")))
    }
}

/// Reject path traversal / separators in join `--as` and member ids used as
/// `joins/{id}.json` filenames.
pub fn validate_member_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(Error::msg(
            "member id must be 1..=128 characters ([A-Za-z0-9:_-])",
        ));
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(Error::msg(
            "member id must not contain '/', '\\\\', '..', or NUL",
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_'))
    {
        return Err(Error::msg(
            "member id must be [A-Za-z0-9:_-] only (no path separators)",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinRequest {
    pub format: u8,
    pub store_id: String,
    pub member_id: String,
    pub as_label: Option<String>,
    pub device: JoinDevice,
    /// Ed25519 signature (hex) over [`JoinRequest::sign_preimage`], by `device`.
    #[serde(default)]
    pub signature_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinDevice {
    pub key_id: String,
    pub age_recipient: String,
    pub verifying_key_hex: String,
}

impl JoinDevice {
    pub fn from_public(device: &DevicePublic) -> Self {
        Self {
            key_id: device.key_id.clone(),
            age_recipient: device.age_recipient.clone(),
            verifying_key_hex: hex::encode(device.verifying_key),
        }
    }

    pub fn to_public(&self) -> Result<DevicePublic> {
        let bytes = hex::decode(&self.verifying_key_hex)
            .map_err(|e| Error::crypto(format!("bad verifying key: {e}")))?;
        if bytes.len() != 32 {
            return Err(Error::crypto("verifying key must be 32 bytes"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        let expected = crate::identity::key_id_from_verifying(&key);
        if expected != self.key_id {
            return Err(Error::msg("join request key_id mismatch"));
        }
        Ok(DevicePublic {
            key_id: self.key_id.clone(),
            age_recipient: self.age_recipient.clone(),
            verifying_key: key,
        })
    }
}

impl JoinRequest {
    pub fn sign_preimage(&self) -> Vec<u8> {
        format!(
            "secretspec-peer-join-v0\n{}\n{}\n{}\n{}\n{}",
            self.store_id,
            self.member_id,
            self.device.key_id,
            self.device.age_recipient,
            self.device.verifying_key_hex
        )
        .into_bytes()
    }

    pub fn signed(identity: &DeviceIdentity, mut request: Self) -> Result<Self> {
        let device = identity.public();
        if request.device.key_id != device.key_id {
            return Err(Error::msg(
                "join request device does not match signing identity",
            ));
        }
        let sig = identity.sign(&request.sign_preimage());
        request.signature_hex = hex::encode(sig);
        Ok(request)
    }

    pub fn verify_signature(&self) -> Result<()> {
        if self.signature_hex.is_empty() {
            return Err(Error::msg(
                "join request is unsigned; refuse enroll without device signature",
            ));
        }
        let device = self.device.to_public()?;
        let vk = verifying_key_from_bytes(&device.verifying_key)?;
        let bytes = hex::decode(&self.signature_hex)
            .map_err(|e| Error::crypto(format!("bad join signature hex: {e}")))?;
        if bytes.len() != 64 {
            return Err(Error::crypto("join signature must be 64 bytes"));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes);
        verify_signature(&vk, &self.sign_preimage(), &sig)
    }
}

pub fn save_identity(path: &Path, bundle: &IdentityBundle) -> Result<()> {
    if let Some(parent) = path.parent() {
        crate::paths::ensure_dir_private(parent)?;
    }
    let json = serde_json::to_vec_pretty(bundle).map_err(|e| Error::msg(e.to_string()))?;
    atomic_write_private(path, &json)
}

pub fn load_identity(path: &Path) -> Result<IdentityBundle> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|e| Error::msg(format!("bad identity file: {e}")))
}

/// Resolve the device identity for a store: CI env overrides the on-disk file.
pub fn resolve_identity(store_id: &str) -> Result<(DeviceIdentity, IdentityBundle)> {
    crate::paths::validate_store_id(store_id)?;
    if let Ok(env) = std::env::var(CI_IDENTITY_ENV) {
        if !env.trim().is_empty() {
            let bundle = IdentityBundle::decode_env(&env)?;
            let identity = bundle.to_identity()?;
            return Ok((identity, bundle));
        }
    }
    let path = crate::paths::identity_path(store_id)?;
    let bundle = load_identity(&path)?;
    let identity = bundle.to_identity()?;
    Ok((identity, bundle))
}

pub fn create_and_save_identity(
    store_id: &str,
    member_id: &str,
    role: &str,
) -> Result<(DeviceIdentity, IdentityBundle)> {
    let identity = generate_device();
    let bundle = IdentityBundle::from_identity(&identity, Some(member_id), Some(role));
    save_identity(&crate::paths::identity_path(store_id)?, &bundle)?;
    Ok((identity, bundle))
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::msg("identity path has no parent"))?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("identity")
    ));
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base64_decode(value: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value.as_bytes())
        .map_err(|e| Error::msg(format!("bad base64 identity: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_member_ids() {
        assert!(validate_member_id("../evil").is_err());
        assert!(validate_member_id("a/b").is_err());
        assert!(validate_member_id("a\\b").is_err());
        assert!(validate_member_id("member:alice").is_ok());
        assert!(validate_member_id("ci:nightly").is_ok());
    }

    #[test]
    fn join_request_round_trip_signature() {
        let id = generate_device();
        let req = JoinRequest::signed(
            &id,
            JoinRequest {
                format: 0,
                store_id: "team".into(),
                member_id: "member:alice".into(),
                as_label: Some("member:alice".into()),
                device: JoinDevice::from_public(&id.public()),
                signature_hex: String::new(),
            },
        )
        .unwrap();
        req.verify_signature().unwrap();
        let mut bad = req.clone();
        bad.member_id = "member:bob".into();
        assert!(bad.verify_signature().is_err());
    }
}
