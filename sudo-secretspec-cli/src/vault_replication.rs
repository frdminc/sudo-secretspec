//! Sealed single-writer replication envelopes for the managed broker.
//!
//! The caller supplies the stream and keys from a pinned, authenticated
//! enrollment. This module does not create enrollment, access files or select
//! recipients from an incoming message.

use std::io::{Read, Write};
use std::num::NonZeroU64;

use age::x25519::{Identity, Recipient};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use secretspec::SecretBytes;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub mod enrollment;
pub mod payload;
pub mod relay;
pub mod runtime;
pub mod storage;

// Version tags domain-separate our Ed25519 signatures from other uses.
const MAGIC: &[u8; 8] = b"SSVRPL\0\x01";
const GROUP_END: usize = MAGIC.len() + 16;
const EPOCH_END: usize = GROUP_END + 8;
const POLICY_END: usize = EPOCH_END + 32;
const SEQUENCE_END: usize = POLICY_END + 8;
const HEADER_LEN: usize = SEQUENCE_END + 32;
const SIGNATURE_LEN: usize = 64;
const MAX_PAYLOAD: usize = 4 * 1024 * 1024;
const MAX_RECIPIENTS: usize = 16;
// Bound framing overhead separately so a sender can use the full payload
// budget even after age's recipient stanzas and chunk tags are added.
const MAX_WIRE: usize = MAX_PAYLOAD + 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("invalid replication envelope")]
    Invalid,
    #[error("replication envelope exceeds the supported size")]
    Oversize,
    #[error("replication envelope is for a different group or enrollment")]
    WrongStream,
    #[error("replication envelope signature did not verify")]
    Signature,
    #[error("replication envelope is older than the saved checkpoint")]
    Stale,
    #[error("replication stream is missing a preceding envelope")]
    Gap,
    #[error("replication envelope conflicts with the saved checkpoint")]
    Fork,
    #[error("replication stream sequence exhausted")]
    Exhausted,
    #[error("replication envelope encryption failed")]
    Encrypt,
    #[error("replication envelope decryption failed")]
    Decrypt,
}

/// Non-secret context pinned separately from the ciphertext relay.
struct Stream {
    pub group: Uuid,
    pub epoch: NonZeroU64,
    pub enrollment_digest: [u8; 32],
    pub writer: VerifyingKey,
}

/// The latest durable position in this stream. Default is the empty stream.
/// Do not reconstruct a cursor from untrusted relay data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Cursor {
    pub sequence: u64,
    pub commitment: [u8; 32],
}

pub struct Sealed {
    pub bytes: Vec<u8>,
    pub next: Cursor,
}

pub enum Opened {
    Replay,
    Next { payload: SecretBytes, next: Cursor },
}

impl Stream {
    /// Seal a bounded payload for the exact eligible recipient set. Persist
    /// the bytes and resulting cursor together before releasing an envelope.
    pub fn seal(
        &self,
        cursor: Cursor,
        payload: &SecretBytes,
        signer: &SigningKey,
        recipients: &[Recipient],
    ) -> Result<Sealed, EnvelopeError> {
        if payload.expose_secret().len() > MAX_PAYLOAD {
            return Err(EnvelopeError::Oversize);
        }
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
            return Err(EnvelopeError::Invalid);
        }
        if signer.verifying_key() != self.writer {
            return Err(EnvelopeError::Signature);
        }
        for recipient in recipients {
            validate_recipient(recipient)?;
        }
        let sequence = cursor
            .sequence
            .checked_add(1)
            .ok_or(EnvelopeError::Exhausted)?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(self.group.as_bytes());
        bytes.extend_from_slice(&self.epoch.get().to_be_bytes());
        bytes.extend_from_slice(&self.enrollment_digest);
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(&cursor.commitment);

        let encryptor = age::Encryptor::with_recipients(
            recipients.iter().map(|key| key as &dyn age::Recipient),
        )
        .map_err(|_| EnvelopeError::Encrypt)?;
        let mut output = encryptor
            .wrap_output(&mut bytes)
            .map_err(|_| EnvelopeError::Encrypt)?;
        output
            .write_all(payload.expose_secret())
            .map_err(|_| EnvelopeError::Encrypt)?;
        output.finish().map_err(|_| EnvelopeError::Encrypt)?;
        let signature = signer.sign(&bytes);
        bytes.extend_from_slice(&signature.to_bytes());
        if bytes.len() > MAX_WIRE {
            return Err(EnvelopeError::Oversize);
        }
        let next = cursor_for(sequence, &bytes);
        Ok(Sealed { bytes, next })
    }

    /// Authenticate framing and continuity before decrypting. The caller
    /// commits the returned cursor only after applying the payload durably.
    pub fn open(
        &self,
        cursor: Cursor,
        bytes: &[u8],
        identity: &Identity,
    ) -> Result<Opened, EnvelopeError> {
        if bytes.len() > MAX_WIRE {
            return Err(EnvelopeError::Oversize);
        }
        if bytes.len() <= HEADER_LEN + SIGNATURE_LEN || !bytes.starts_with(MAGIC) {
            return Err(EnvelopeError::Invalid);
        }
        if bytes[MAGIC.len()..GROUP_END] != *self.group.as_bytes()
            || bytes[GROUP_END..EPOCH_END] != self.epoch.get().to_be_bytes()
            || bytes[EPOCH_END..POLICY_END] != self.enrollment_digest
        {
            return Err(EnvelopeError::WrongStream);
        }
        let (signed, signature) = bytes.split_at(bytes.len() - SIGNATURE_LEN);
        let signature = Signature::from_slice(signature).map_err(|_| EnvelopeError::Signature)?;
        self.writer
            .verify_strict(signed, &signature)
            .map_err(|_| EnvelopeError::Signature)?;

        let sequence = u64::from_be_bytes(
            signed[POLICY_END..SEQUENCE_END]
                .try_into()
                .map_err(|_| EnvelopeError::Invalid)?,
        );
        if sequence == 0 {
            return Err(EnvelopeError::Invalid);
        }
        let next = cursor_for(sequence, bytes);
        if sequence == cursor.sequence {
            return if next == cursor {
                Ok(Opened::Replay)
            } else {
                Err(EnvelopeError::Fork)
            };
        }
        if sequence < cursor.sequence {
            return Err(EnvelopeError::Stale);
        }
        if sequence - cursor.sequence != 1 {
            return Err(EnvelopeError::Gap);
        }
        if signed[SEQUENCE_END..HEADER_LEN] != cursor.commitment {
            return Err(EnvelopeError::Fork);
        }

        let ciphertext = &signed[HEADER_LEN..];
        let decryptor = age::Decryptor::new(ciphertext).map_err(|_| EnvelopeError::Decrypt)?;
        let mut input = decryptor
            .decrypt(std::iter::once(identity as &dyn age::Identity))
            .map_err(|_| EnvelopeError::Decrypt)?;
        // Read through EOF to authenticate the entire encrypted stream before
        // releasing any payload. The temporary plaintext buffer is wiped.
        let mut payload = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        input
            .read_to_end(&mut payload)
            .map_err(|_| EnvelopeError::Decrypt)?;
        if payload.len() > MAX_PAYLOAD {
            return Err(EnvelopeError::Oversize);
        }
        Ok(Opened::Next {
            payload: SecretBytes::from_slice(&payload),
            next,
        })
    }
}

fn cursor_for(sequence: u64, bytes: &[u8]) -> Cursor {
    Cursor {
        sequence,
        commitment: Sha256::digest(bytes).into(),
    }
}

fn validate_recipient(recipient: &Recipient) -> Result<(), EnvelopeError> {
    let (_, bytes) = bech32::decode(&recipient.to_string()).map_err(|_| EnvelopeError::Invalid)?;
    let public_key = bytes.try_into().map_err(|_| EnvelopeError::Invalid)?;
    // Check contributory behavior with a fixed public scalar before asking
    // age to wrap a key. This probe uses no local private key or payload.
    if x25519_dalek::x25519([42; 32], public_key) == [0; 32] {
        return Err(EnvelopeError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Stream, SigningKey, Identity, SecretBytes) {
        let signer = SigningKey::from_bytes(&[7; 32]);
        (
            Stream {
                group: Uuid::new_v4(),
                epoch: NonZeroU64::MIN,
                enrollment_digest: [42; 32],
                writer: signer.verifying_key(),
            },
            signer,
            Identity::generate(),
            SecretBytes::from_slice(b"synthetic vault fixture\0\xff"),
        )
    }

    #[test]
    fn replicas_receive_only_authenticated_ciphertext_and_replay_is_idempotent() {
        let (stream, signer, first, payload) = fixture();
        let second = Identity::generate();
        let empty = Cursor::default();
        let sealed = stream
            .seal(
                empty,
                &payload,
                &signer,
                &[first.to_public(), second.to_public()],
            )
            .unwrap();
        assert!(
            !sealed
                .bytes
                .windows(payload.expose_secret().len())
                .any(|window| window == payload.expose_secret())
        );
        for identity in [&first, &second] {
            let Opened::Next {
                payload: received,
                next,
            } = stream.open(empty, &sealed.bytes, identity).unwrap()
            else {
                panic!("new envelope returned no payload");
            };
            assert_eq!(received, payload);
            assert_eq!(next, sealed.next);
            assert!(matches!(
                stream.open(next, &sealed.bytes, identity),
                Ok(Opened::Replay)
            ));
        }
        assert!(matches!(
            stream.open(empty, &sealed.bytes, &Identity::generate()),
            Err(EnvelopeError::Decrypt)
        ));
    }

    #[test]
    fn receiver_refuses_wrong_membership_and_modified_ciphertext() {
        let (mut stream, signer, identity, payload) = fixture();
        let empty = Cursor::default();
        let mut sealed = stream
            .seal(empty, &payload, &signer, &[identity.to_public()])
            .unwrap();
        stream.enrollment_digest[0] ^= 1;
        assert!(matches!(
            stream.open(empty, &sealed.bytes, &identity),
            Err(EnvelopeError::WrongStream)
        ));
        stream.enrollment_digest[0] ^= 1;
        sealed.bytes[HEADER_LEN] ^= 1;
        assert!(matches!(
            stream.open(empty, &sealed.bytes, &identity),
            Err(EnvelopeError::Signature)
        ));
        assert!(matches!(
            stream.open(empty, &sealed.bytes[..HEADER_LEN], &identity),
            Err(EnvelopeError::Invalid)
        ));
    }

    #[test]
    fn refuses_out_of_policy_keys_and_input_limits() {
        let (stream, signer, identity, payload) = fixture();
        let empty = Cursor::default();
        let outsider = SigningKey::from_bytes(&[99; 32]);
        let encoded =
            bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("age").unwrap(), &[0; 32]).unwrap();
        let invalid_recipient = encoded.parse::<Recipient>().unwrap();
        assert!(matches!(
            stream.seal(empty, &payload, &signer, &[invalid_recipient]),
            Err(EnvelopeError::Invalid)
        ));
        assert!(matches!(
            stream.seal(empty, &payload, &outsider, &[identity.to_public()]),
            Err(EnvelopeError::Signature)
        ));
        assert!(matches!(
            stream.open(empty, &vec![0; MAX_WIRE + 1], &identity),
            Err(EnvelopeError::Oversize)
        ));
    }

    #[test]
    fn receiver_detects_gaps_and_refuses_divergent_writer_histories() {
        let (stream, signer, identity, payload) = fixture();
        let empty = Cursor::default();
        let recipients = [identity.to_public()];
        let first = stream.seal(empty, &payload, &signer, &recipients).unwrap();
        let fork = stream.seal(empty, &payload, &signer, &recipients).unwrap();
        let second = stream
            .seal(first.next, &payload, &signer, &recipients)
            .unwrap();
        assert!(matches!(
            stream.open(empty, &second.bytes, &identity),
            Err(EnvelopeError::Gap)
        ));
        assert!(matches!(
            stream.open(first.next, &fork.bytes, &identity),
            Err(EnvelopeError::Fork)
        ));
        assert!(matches!(
            stream.open(fork.next, &second.bytes, &identity),
            Err(EnvelopeError::Fork)
        ));
        assert!(matches!(
            stream.open(second.next, &first.bytes, &identity),
            Err(EnvelopeError::Stale)
        ));
        assert!(matches!(
            stream.open(first.next, &second.bytes, &identity),
            Ok(Opened::Next { next, .. }) if next == second.next
        ));
    }
}
