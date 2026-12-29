//! Bounded, ordered credential updates inside an authenticated envelope.

use ed25519_dalek::SigningKey;
use secretspec::SecretBytes;
use uuid::Uuid;
use zeroize::Zeroizing;

use age::x25519::Identity;

use super::{Cursor, EnvelopeError, MAX_PAYLOAD, Opened, Sealed, enrollment::VerifiedEnrollment};

const MAGIC: &[u8; 8] = b"SSVRPLD\x01";
pub(super) const BATCH_HEADER_LEN: usize = MAGIC.len() + 1 + 2;
const UPDATE: u8 = 0;
const CHECKPOINT: u8 = 1;
const DELETE: u8 = 0;
const PUT: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchKind {
    Update,
    Checkpoint,
}

pub struct Batch {
    pub kind: BatchKind,
    pub changes: Vec<Change>,
}

pub struct Change {
    pub slot: Uuid,
    /// A tombstone explicitly carries no value.
    pub value: Option<SecretBytes>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BatchError {
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error("invalid replication batch")]
    Invalid,
    #[error("replication batch is outside the enrolled slot catalog")]
    Scope,
    #[error("replication batch exceeds the supported size")]
    Oversize,
}

pub enum OpenedBatch {
    Replay,
    Next { batch: Batch, next: Cursor },
}

impl VerifiedEnrollment {
    pub fn seal_batch(
        &self,
        cursor: Cursor,
        batch: &Batch,
        signer: &SigningKey,
    ) -> Result<Sealed, BatchError> {
        let ordered = batch.ordered_changes(self.slots())?;
        let payload = encode(batch.kind, &ordered)?;
        Ok(self.seal(cursor, &payload, signer)?)
    }

    pub fn open_batch(
        &self,
        cursor: Cursor,
        envelope: &[u8],
        recipient: &Identity,
    ) -> Result<OpenedBatch, BatchError> {
        match self.open(cursor, envelope, recipient)? {
            Opened::Replay => Ok(OpenedBatch::Replay),
            Opened::Next { payload, next } => {
                let batch = decode(payload.expose_secret(), self.slots())?;
                Ok(OpenedBatch::Next { batch, next })
            }
        }
    }
}

impl Batch {
    fn ordered_changes(&self, catalog: &[Uuid]) -> Result<Vec<&Change>, BatchError> {
        let mut changes = self.changes.iter().collect::<Vec<_>>();
        changes.sort_unstable_by_key(|change| change.slot);
        validate_slots(self.kind, changes.iter().map(|change| change.slot), catalog)?;
        Ok(changes)
    }
}

fn validate_slots(
    kind: BatchKind,
    slots: impl ExactSizeIterator<Item = Uuid>,
    catalog: &[Uuid],
) -> Result<(), BatchError> {
    if slots.len() == 0 || slots.len() > catalog.len() {
        return Err(BatchError::Scope);
    }
    if kind == BatchKind::Checkpoint && slots.len() != catalog.len() {
        return Err(BatchError::Scope);
    }
    let mut previous = None;
    for slot in slots {
        if previous.is_some_and(|older| older >= slot) || !catalog.contains(&slot) {
            return Err(BatchError::Scope);
        }
        previous = Some(slot);
    }
    Ok(())
}

fn encode(kind: BatchKind, changes: &[&Change]) -> Result<SecretBytes, BatchError> {
    let mut size = BATCH_HEADER_LEN;
    for change in changes {
        size = encoded_size_with(
            size,
            change
                .value
                .as_ref()
                .map(|value| value.expose_secret().len()),
        )?;
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    bytes.extend_from_slice(MAGIC);
    bytes.push(match kind {
        BatchKind::Update => UPDATE,
        BatchKind::Checkpoint => CHECKPOINT,
    });
    let count = u16::try_from(changes.len()).map_err(|_| BatchError::Oversize)?;
    bytes.extend_from_slice(&count.to_be_bytes());
    for change in changes {
        bytes.extend_from_slice(change.slot.as_bytes());
        match &change.value {
            Some(value) => {
                bytes.push(PUT);
                let data = value.expose_secret();
                let length = u32::try_from(data.len()).map_err(|_| BatchError::Oversize)?;
                bytes.extend_from_slice(&length.to_be_bytes());
                bytes.extend_from_slice(data);
            }
            None => bytes.push(DELETE),
        }
    }
    Ok(SecretBytes::from_slice(&bytes))
}

pub(super) fn encoded_size_with(
    size: usize,
    value_length: Option<usize>,
) -> Result<usize, BatchError> {
    let mut size = size.checked_add(17).ok_or(BatchError::Oversize)?;
    if let Some(value_length) = value_length {
        size = size
            .checked_add(4)
            .and_then(|size| size.checked_add(value_length))
            .ok_or(BatchError::Oversize)?;
    }
    if size > MAX_PAYLOAD {
        return Err(BatchError::Oversize);
    }
    Ok(size)
}

fn decode(mut bytes: &[u8], catalog: &[Uuid]) -> Result<Batch, BatchError> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(BatchError::Oversize);
    }
    if take(&mut bytes, MAGIC.len())? != MAGIC {
        return Err(BatchError::Invalid);
    }
    let kind = match take(&mut bytes, 1)?[0] {
        UPDATE => BatchKind::Update,
        CHECKPOINT => BatchKind::Checkpoint,
        _ => return Err(BatchError::Invalid),
    };
    let count = usize::from(u16::from_be_bytes(read_array(&mut bytes)?));
    if count > catalog.len() {
        return Err(BatchError::Scope);
    }
    let mut changes = Vec::with_capacity(count);
    for _ in 0..count {
        let slot = Uuid::from_bytes(read_array(&mut bytes)?);
        let value = match take(&mut bytes, 1)?[0] {
            DELETE => None,
            PUT => {
                let length = u32::from_be_bytes(read_array(&mut bytes)?) as usize;
                Some(SecretBytes::from_slice(take(&mut bytes, length)?))
            }
            _ => return Err(BatchError::Invalid),
        };
        changes.push(Change { slot, value });
    }
    if !bytes.is_empty() {
        return Err(BatchError::Invalid);
    }
    validate_slots(kind, changes.iter().map(|change| change.slot), catalog)?;
    Ok(Batch { kind, changes })
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], BatchError> {
    let (field, rest) = input.split_at_checked(size).ok_or(BatchError::Invalid)?;
    *input = rest;
    Ok(field)
}

fn read_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], BatchError> {
    take(input, N)?.try_into().map_err(|_| BatchError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::super::enrollment::Enrollment;
    use super::*;
    use sha2::{Digest, Sha256};
    use std::num::NonZeroU64;

    fn fixture() -> (VerifiedEnrollment, Identity, SigningKey, [Uuid; 2]) {
        let root = SigningKey::from_bytes(&[5; 32]);
        let writer = SigningKey::from_bytes(&[6; 32]);
        let recipient = Identity::generate();
        let slots = [Uuid::from_u128(1), Uuid::from_u128(2)];
        let group = Uuid::new_v4();
        let wire = Enrollment {
            group,
            epoch: NonZeroU64::MIN,
            previous: [0; 32],
            writer: writer.verifying_key().to_bytes(),
            recipients: vec![recipient.to_public().to_string()],
            slots: slots.to_vec(),
        }
        .sign(&root)
        .unwrap();
        let enrollment = VerifiedEnrollment::from_pin(
            &wire,
            root.verifying_key(),
            group,
            Sha256::digest(&wire).into(),
        )
        .unwrap();
        (enrollment, recipient, writer, slots)
    }

    #[test]
    fn checkpoint_round_trip_preserves_the_difference_between_empty_and_deleted() {
        let (enrollment, recipient, writer, [first, second]) = fixture();
        let batch = Batch {
            kind: BatchKind::Checkpoint,
            changes: vec![
                Change {
                    slot: second,
                    value: None,
                },
                Change {
                    slot: first,
                    value: Some(SecretBytes::from_slice(b"")),
                },
            ],
        };
        let cursor = Cursor::default();
        let sealed = enrollment.seal_batch(cursor, &batch, &writer).unwrap();
        let OpenedBatch::Next { batch, next } = enrollment
            .open_batch(cursor, &sealed.bytes, &recipient)
            .unwrap()
        else {
            panic!("first checkpoint returned no batch");
        };
        assert_eq!(batch.kind, BatchKind::Checkpoint);
        assert_eq!(batch.changes[0].slot, first);
        assert_eq!(batch.changes[0].value, Some(SecretBytes::from_slice(b"")));
        assert_eq!(batch.changes[1].slot, second);
        assert!(batch.changes[1].value.is_none());
        assert_eq!(next, sealed.next);
    }

    #[test]
    fn sender_and_receiver_reject_a_batch_outside_the_signed_slot_catalog() {
        let (enrollment, recipient, writer, [first, _]) = fixture();
        let mut batch = Batch {
            kind: BatchKind::Checkpoint,
            changes: vec![Change {
                slot: first,
                value: None,
            }],
        };
        let cursor = Cursor::default();
        assert!(matches!(
            enrollment.seal_batch(cursor, &batch, &writer),
            Err(BatchError::Scope)
        ));
        batch.kind = BatchKind::Update;
        batch.changes[0].slot = Uuid::from_u128(3);
        assert!(matches!(
            enrollment.seal_batch(cursor, &batch, &writer),
            Err(BatchError::Scope)
        ));
        let payload = encode(batch.kind, &[&batch.changes[0]]).unwrap();
        let sealed = enrollment.seal(cursor, &payload, &writer).unwrap();
        assert!(matches!(
            enrollment.open_batch(cursor, &sealed.bytes, &recipient),
            Err(BatchError::Scope)
        ));
    }
}
