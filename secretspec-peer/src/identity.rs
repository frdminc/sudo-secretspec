use crate::error::{Error, Result};
use age::secrecy::ExposeSecret;
use age::x25519;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fingerprint of an Ed25519 verifying key (`peer-key-v0` || raw 32 bytes), hex.
pub type KeyId = String;

/// Device identity: age X25519 decrypt + Ed25519 sign.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceIdentity {
    #[zeroize(skip)]
    pub key_id: KeyId,
    /// Bech32 `AGE-SECRET-KEY-1…` string.
    age_secret: String,
    signing: [u8; 32],
}

impl Clone for DeviceIdentity {
    fn clone(&self) -> Self {
        Self {
            key_id: self.key_id.clone(),
            age_secret: self.age_secret.clone(),
            signing: self.signing,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePublic {
    pub key_id: KeyId,
    pub age_recipient: String,
    pub verifying_key: [u8; 32],
}

/// Generate a new device identity.
pub fn generate_device() -> DeviceIdentity {
    let signing = SigningKey::generate(&mut OsRng);
    let age = x25519::Identity::generate();
    DeviceIdentity::from_parts(age.to_string().expose_secret().to_string(), signing)
}

impl DeviceIdentity {
    pub fn from_parts(age_secret: String, signing: SigningKey) -> Self {
        let verifying = signing.verifying_key().to_bytes();
        Self {
            key_id: key_id_from_verifying(&verifying),
            age_secret,
            signing: signing.to_bytes(),
        }
    }

    pub fn public(&self) -> DevicePublic {
        DevicePublic {
            key_id: self.key_id.clone(),
            age_recipient: self.age_recipient().to_string(),
            verifying_key: self.verifying_key().to_bytes(),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        SigningKey::from_bytes(&self.signing).verifying_key()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.signing)
            .sign(message)
            .to_bytes()
    }

    pub fn age_identity(&self) -> Result<x25519::Identity> {
        self.age_secret
            .parse()
            .map_err(|e| Error::crypto(format!("parse age identity: {e}")))
    }

    pub fn age_recipient(&self) -> x25519::Recipient {
        self.age_identity()
            .expect("stored age identity is valid")
            .to_public()
    }

    /// Bech32 `AGE-SECRET-KEY-1…` for persistence / CI bundles.
    pub fn age_secret_bech32(&self) -> &str {
        &self.age_secret
    }

    /// Raw Ed25519 signing seed (32 bytes) for persistence / CI bundles.
    pub fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing
    }
}

pub fn key_id_from_verifying(verifying: &[u8; 32]) -> KeyId {
    let mut hasher = Sha256::new();
    hasher.update(b"peer-key-v0");
    hasher.update(verifying);
    hex::encode(hasher.finalize())
}

pub fn verifying_key_from_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(bytes).map_err(|e| Error::crypto(format!("bad verifying key: {e}")))
}

pub fn verify_signature(
    verifying: &VerifyingKey,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    verifying
        .verify(message, &Signature::from_bytes(signature))
        .map_err(|e| Error::crypto(format!("bad signature: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_has_stable_key_id() {
        let id = generate_device();
        let again = key_id_from_verifying(&id.verifying_key().to_bytes());
        assert_eq!(id.key_id, again);
        assert_eq!(id.key_id.len(), 64);
    }

    #[test]
    fn sign_verify_round_trip() {
        let id = generate_device();
        let msg = b"peer-test";
        let sig = id.sign(msg);
        verify_signature(&id.verifying_key(), msg, &sig).unwrap();
    }

    #[test]
    fn age_recipient_round_trip() {
        let id = generate_device();
        let recipient: x25519::Recipient = id.age_recipient().to_string().parse().unwrap();
        assert_eq!(recipient.to_string(), id.public().age_recipient);
    }
}
