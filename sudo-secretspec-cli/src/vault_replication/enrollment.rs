//! Offline-signed enrollment for a single-writer managed replica group.

use std::collections::HashSet;
use std::num::NonZeroU64;

use age::x25519::{Identity, Recipient};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use secretspec::SecretBytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{Cursor, EnvelopeError, MAX_RECIPIENTS, Opened, Sealed, Stream, validate_recipient};

const MAGIC: &[u8; 8] = b"SSVRST\0\x01";
const SIGNATURE_LEN: usize = 64;
const MAX_DOCUMENT: usize = 64 * 1024;
const MAX_SLOTS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EnrollmentError {
    #[error("invalid replication enrollment document")]
    Invalid,
    #[error("replication enrollment was not signed by the pinned root")]
    Signature,
    #[error("replication enrollment differs from the pinned group or checkpoint")]
    WrongCheckpoint,
}

/// Public keys and unrelated opaque slot identifiers. Keep the local mapping
/// from these slots to credential declarations outside the signed document.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub group: Uuid,
    pub epoch: NonZeroU64,
    pub previous: [u8; 32],
    pub writer: [u8; 32],
    pub recipients: Vec<String>,
    pub slots: Vec<Uuid>,
}

pub struct VerifiedEnrollment {
    stream: Stream,
    root: VerifyingKey,
    recipients: Vec<Recipient>,
    slots: Vec<Uuid>,
}

impl Enrollment {
    /// Sign an enrollment in the offline administration environment after
    /// verifying the recipients and their proof of key possession.
    pub fn sign(&self, root: &SigningKey) -> Result<Vec<u8>, EnrollmentError> {
        let (writer, _) = self.validated_keys()?;
        if writer == root.verifying_key() {
            return Err(EnrollmentError::Invalid);
        }
        let json = serde_json::to_vec(self).map_err(|_| EnrollmentError::Invalid)?;
        if MAGIC.len() + json.len() + SIGNATURE_LEN > MAX_DOCUMENT {
            return Err(EnrollmentError::Invalid);
        }
        let mut bytes = Vec::from(MAGIC.as_slice());
        bytes.extend_from_slice(&json);
        let signature = root.sign(&bytes);
        bytes.extend_from_slice(&signature.to_bytes());
        Ok(bytes)
    }

    fn validated_keys(&self) -> Result<(VerifyingKey, Vec<Recipient>), EnrollmentError> {
        if self.group.is_nil()
            || (self.epoch == NonZeroU64::MIN) != (self.previous == [0; 32])
            || self.slots.is_empty()
            || self.slots.len() > MAX_SLOTS
            || self.slots.iter().any(Uuid::is_nil)
            || self.slots.iter().collect::<HashSet<_>>().len() != self.slots.len()
            || self.recipients.is_empty()
            || self.recipients.len() > MAX_RECIPIENTS
        {
            return Err(EnrollmentError::Invalid);
        }
        let writer =
            VerifyingKey::from_bytes(&self.writer).map_err(|_| EnrollmentError::Invalid)?;
        if writer.is_weak() {
            return Err(EnrollmentError::Invalid);
        }
        let mut seen = HashSet::new();
        let mut recipients = Vec::new();
        for encoded in &self.recipients {
            let recipient: Recipient = encoded.parse().map_err(|_| EnrollmentError::Invalid)?;
            let canonical = recipient.to_string();
            if &canonical != encoded || !seen.insert(canonical) {
                return Err(EnrollmentError::Invalid);
            }
            validate_recipient(&recipient).map_err(|_| EnrollmentError::Invalid)?;
            recipients.push(recipient);
        }
        Ok((writer, recipients))
    }
}

impl VerifiedEnrollment {
    /// Bootstrap only from an out-of-band pin of the group, offline verifying
    /// key and exact enrollment digest. A valid old signature is insufficient.
    pub fn from_pin(
        bytes: &[u8],
        root: VerifyingKey,
        group: Uuid,
        digest: [u8; 32],
    ) -> Result<Self, EnrollmentError> {
        let (document, verified) = Self::verify(bytes, root)?;
        if document.group != group || verified.digest() != digest {
            return Err(EnrollmentError::WrongCheckpoint);
        }
        Ok(verified)
    }

    /// Check the next enrollment against the protected preceding checkpoint.
    /// The caller still has to reconcile the old stream before enabling it.
    pub fn successor(&self, bytes: &[u8]) -> Result<Self, EnrollmentError> {
        let (document, verified) = Self::verify(bytes, self.root)?;
        if document.group != self.stream.group
            || self.stream.epoch.get().checked_add(1) != Some(document.epoch.get())
            || document.previous != self.digest()
        {
            return Err(EnrollmentError::WrongCheckpoint);
        }
        Ok(verified)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.stream.enrollment_digest
    }

    #[must_use]
    pub fn group(&self) -> Uuid {
        self.stream.group
    }

    #[must_use]
    pub fn epoch(&self) -> NonZeroU64 {
        self.stream.epoch
    }

    #[must_use]
    pub fn slots(&self) -> &[Uuid] {
        &self.slots
    }

    pub(super) fn is_writer(&self, signer: &SigningKey) -> bool {
        signer.verifying_key() == self.stream.writer
    }

    pub(super) fn is_recipient(&self, identity: &Identity) -> bool {
        let public = identity.to_public();
        self.recipients.iter().any(|member| member == &public)
    }

    pub(super) fn seal(
        &self,
        cursor: Cursor,
        payload: &SecretBytes,
        signer: &SigningKey,
    ) -> Result<Sealed, EnvelopeError> {
        self.stream.seal(cursor, payload, signer, &self.recipients)
    }

    pub(super) fn open(
        &self,
        cursor: Cursor,
        envelope: &[u8],
        recipient: &Identity,
    ) -> Result<Opened, EnvelopeError> {
        let public = recipient.to_public();
        if !self.recipients.iter().any(|member| member == &public) {
            return Err(EnvelopeError::Decrypt);
        }
        self.stream.open(cursor, envelope, recipient)
    }

    fn verify(bytes: &[u8], root: VerifyingKey) -> Result<(Enrollment, Self), EnrollmentError> {
        if bytes.len() <= MAGIC.len() + SIGNATURE_LEN
            || bytes.len() > MAX_DOCUMENT
            || !bytes.starts_with(MAGIC)
        {
            return Err(EnrollmentError::Invalid);
        }
        let (signed, signature) = bytes.split_at(bytes.len() - SIGNATURE_LEN);
        let signature = Signature::from_slice(signature).map_err(|_| EnrollmentError::Signature)?;
        root.verify_strict(signed, &signature)
            .map_err(|_| EnrollmentError::Signature)?;
        let document: Enrollment =
            serde_json::from_slice(&signed[MAGIC.len()..]).map_err(|_| EnrollmentError::Invalid)?;
        let (writer, recipients) = document.validated_keys()?;
        if writer == root {
            return Err(EnrollmentError::Invalid);
        }
        let verified = Self {
            stream: Stream {
                group: document.group,
                epoch: document.epoch,
                enrollment_digest: Sha256::digest(bytes).into(),
                writer,
            },
            root,
            recipients,
            slots: document.slots.clone(),
        };
        Ok((document, verified))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(recipient: &Identity, writer: &SigningKey) -> Enrollment {
        Enrollment {
            group: Uuid::new_v4(),
            epoch: NonZeroU64::MIN,
            previous: [0; 32],
            writer: writer.verifying_key().to_bytes(),
            recipients: vec![recipient.to_public().to_string()],
            slots: vec![Uuid::new_v4()],
        }
    }

    #[test]
    fn pinned_enrollment_is_the_only_source_of_writer_and_recipient_keys() {
        let root = SigningKey::from_bytes(&[1; 32]);
        let writer = SigningKey::from_bytes(&[2; 32]);
        let outsider = SigningKey::from_bytes(&[3; 32]);
        let recipient = Identity::generate();
        let document = document(&recipient, &writer);
        let wire = document.sign(&root).unwrap();
        let digest = Sha256::digest(&wire).into();

        assert!(matches!(
            VerifiedEnrollment::from_pin(&wire, outsider.verifying_key(), document.group, digest),
            Err(EnrollmentError::Signature)
        ));
        assert!(matches!(
            VerifiedEnrollment::from_pin(&wire, root.verifying_key(), document.group, [0; 32]),
            Err(EnrollmentError::WrongCheckpoint)
        ));
        let enrollment =
            VerifiedEnrollment::from_pin(&wire, root.verifying_key(), document.group, digest)
                .unwrap();
        assert_eq!(enrollment.slots(), document.slots);
        let payload = SecretBytes::from_slice(b"synthetic enrollment test");
        assert!(matches!(
            enrollment.seal(Cursor::default(), &payload, &outsider),
            Err(EnvelopeError::Signature)
        ));
        let sealed = enrollment
            .seal(Cursor::default(), &payload, &writer)
            .unwrap();
        assert!(matches!(
            enrollment.open(Cursor::default(), &sealed.bytes, &Identity::generate()),
            Err(EnvelopeError::Decrypt)
        ));
        assert!(matches!(
            enrollment.open(Cursor::default(), &sealed.bytes, &recipient),
            Ok(Opened::Next { payload: value, .. }) if value == payload
        ));
    }

    #[test]
    fn rejects_an_enrollment_that_uses_the_root_as_its_online_writer() {
        let root = SigningKey::from_bytes(&[1; 32]);
        let document = document(&Identity::generate(), &root);
        assert!(matches!(
            document.sign(&root),
            Err(EnrollmentError::Invalid)
        ));

        let mut bytes = Vec::from(MAGIC.as_slice());
        bytes.extend_from_slice(&serde_json::to_vec(&document).unwrap());
        let signature = root.sign(&bytes);
        bytes.extend_from_slice(&signature.to_bytes());
        assert!(matches!(
            VerifiedEnrollment::from_pin(
                &bytes,
                root.verifying_key(),
                document.group,
                Sha256::digest(&bytes).into(),
            ),
            Err(EnrollmentError::Invalid)
        ));
    }

    #[test]
    fn membership_advances_only_from_the_pinned_epoch_and_retires_the_old_stream() {
        let root = SigningKey::from_bytes(&[1; 32]);
        let writer = SigningKey::from_bytes(&[2; 32]);
        let recipient = Identity::generate();
        let replacement = Identity::generate();
        let mut document = document(&recipient, &writer);
        let original = document.sign(&root).unwrap();
        let initial = VerifiedEnrollment::from_pin(
            &original,
            root.verifying_key(),
            document.group,
            Sha256::digest(&original).into(),
        )
        .unwrap();
        document.epoch = NonZeroU64::new(2).unwrap();
        document.previous = [9; 32];
        assert!(matches!(
            initial.successor(&document.sign(&root).unwrap()),
            Err(EnrollmentError::WrongCheckpoint)
        ));
        document.previous = initial.digest();
        document.recipients = vec![replacement.to_public().to_string()];
        let successor = initial.successor(&document.sign(&root).unwrap()).unwrap();
        assert!(matches!(
            successor.successor(&original),
            Err(EnrollmentError::WrongCheckpoint)
        ));
        let payload = SecretBytes::from_slice(b"synthetic prior epoch test");
        let sealed = initial.seal(Cursor::default(), &payload, &writer).unwrap();
        assert!(matches!(
            successor.open(Cursor::default(), &sealed.bytes, &replacement),
            Err(EnvelopeError::WrongStream)
        ));
    }
}
