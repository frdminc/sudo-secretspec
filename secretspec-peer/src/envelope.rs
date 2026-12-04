//! Draft format-0 envelope: encrypt-then-sign.
//!
//! Construction (spec §4.2 / §4.4):
//! 1. `preimage` = unsigned outer fields excluding `op_id` and `signature`
//! 2. `op_id = H(peer-op-id-v0 ‖ preimage)`
//! 3. `signature = Sign(peer-op-sign-v0 ‖ preimage ‖ op_id)`

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, DevicePublic, verify_signature};
use crate::types::{FORMAT_DRAFT, Hlc, InnerOp, KindClass, MAGIC, OpKind, OuterOp, VerifiedOp};
use age::{Encryptor, Recipient};
use sha2::{Digest, Sha256};
use std::io::Write;

const DOMAIN_OP_ID: &[u8] = b"peer-op-id-v0";
const DOMAIN_SIGN: &[u8] = b"peer-op-sign-v0";
const DOMAIN_CT: &[u8] = b"peer-ciphertext-v0";

pub fn ciphertext_digest(ciphertext: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_CT);
    hasher.update(ciphertext);
    hasher.finalize().into()
}

fn encode_inner(inner: &InnerOp) -> Vec<u8> {
    let mut out = Vec::new();
    codec::write_str(&mut out, inner.kind.as_str());
    codec::write_str(&mut out, &inner.item);
    write_string_list(&mut out, &inner.parents);
    write_string_list(&mut out, &inner.frontier);
    codec::write_u64(&mut out, inner.hlc.wall_ms as u64);
    codec::write_u32(&mut out, inner.hlc.counter);
    codec::write_str(&mut out, &inner.hlc.author_key_id);
    match &inner.value {
        Some(value) => {
            codec::write_u8(&mut out, 1);
            codec::write_bytes(&mut out, value);
        }
        None => codec::write_u8(&mut out, 0),
    }
    codec::write_str(&mut out, &inner.author_key_id);
    codec::write_str(&mut out, &inner.recipients_epoch);
    write_opt_str(&mut out, inner.member_id.as_deref());
    write_opt_str(&mut out, inner.member_role.as_deref());
    write_opt_str(&mut out, inner.age_recipient.as_deref());
    match &inner.verifying_key {
        Some(key) => {
            codec::write_u8(&mut out, 1);
            out.extend_from_slice(key);
        }
        None => codec::write_u8(&mut out, 0),
    }
    match &inner.policy_blob {
        Some(blob) => {
            codec::write_u8(&mut out, 1);
            codec::write_bytes(&mut out, blob);
        }
        None => codec::write_u8(&mut out, 0),
    }
    out
}

fn decode_inner(bytes: &[u8]) -> Result<InnerOp> {
    let mut r = Reader::new(bytes);
    let kind = OpKind::parse(&r.string()?).ok_or_else(|| Error::envelope("bad kind"))?;
    let item = r.string()?;
    let parents = read_string_list(&mut r)?;
    let frontier = read_string_list(&mut r)?;
    let wall_ms = r.u64()? as i64;
    let counter = r.u32()?;
    let hlc_author = r.string()?;
    let value = match r.u8()? {
        0 => None,
        1 => Some(r.bytes()?.to_vec()),
        _ => return Err(Error::envelope("bad value tag")),
    };
    let author_key_id = r.string()?;
    let recipients_epoch = r.string()?;
    let member_id = read_opt_str(&mut r)?;
    let member_role = read_opt_str(&mut r)?;
    let age_recipient = read_opt_str(&mut r)?;
    let verifying_key = match r.u8()? {
        0 => None,
        1 => Some(r.fixed::<32>()?),
        _ => return Err(Error::envelope("bad verifying_key tag")),
    };
    let policy_blob = match r.u8()? {
        0 => None,
        1 => Some(r.bytes()?.to_vec()),
        _ => return Err(Error::envelope("bad policy tag")),
    };
    if r.remaining() != 0 {
        return Err(Error::envelope("trailing inner bytes"));
    }
    Ok(InnerOp {
        kind,
        item,
        parents,
        frontier,
        hlc: Hlc {
            wall_ms,
            counter,
            author_key_id: hlc_author,
        },
        value,
        author_key_id,
        recipients_epoch,
        member_id,
        member_role,
        age_recipient,
        verifying_key,
        policy_blob,
    })
}

fn write_string_list(out: &mut Vec<u8>, values: &[String]) {
    codec::write_u32(out, values.len() as u32);
    for value in values {
        codec::write_str(out, value);
    }
}

fn read_string_list(r: &mut Reader<'_>) -> Result<Vec<String>> {
    let count = r.u32()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.string()?);
    }
    Ok(out)
}

fn write_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(v) => {
            codec::write_u8(out, 1);
            codec::write_str(out, v);
        }
        None => codec::write_u8(out, 0),
    }
}

fn read_opt_str(r: &mut Reader<'_>) -> Result<Option<String>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.string()?)),
        _ => Err(Error::envelope("bad optional string tag")),
    }
}

pub fn encrypt_to_recipients(
    plaintext: &[u8],
    recipients: &[age::x25519::Recipient],
) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(Error::crypto("no recipients"));
    }
    let boxes: Vec<Box<dyn Recipient + Send>> = recipients
        .iter()
        .map(|r| Box::new(r.clone()) as Box<dyn Recipient + Send>)
        .collect();
    let encryptor = Encryptor::with_recipients(boxes.iter().map(|r| r.as_ref() as &dyn Recipient))
        .expect("non-empty recipients");
    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| Error::crypto(format!("age wrap: {e}")))?;
    writer
        .write_all(plaintext)
        .map_err(|e| Error::crypto(format!("age write: {e}")))?;
    writer
        .finish()
        .map_err(|e| Error::crypto(format!("age finish: {e}")))?;
    Ok(ciphertext)
}

pub fn decrypt_with_identity(ciphertext: &[u8], identity: &DeviceIdentity) -> Result<Vec<u8>> {
    let age_id = identity.age_identity()?;
    age::decrypt(&age_id, ciphertext).map_err(|e| Error::crypto(format!("age decrypt: {e}")))
}

/// Unsigned outer body excluding `op_id` and `signature`.
pub fn unsigned_preimage(
    format: u8,
    store_id: &str,
    author_key_id: &str,
    kind_class: KindClass,
    ciphertext: &[u8],
    ciphertext_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    codec::write_u8(&mut out, format);
    codec::write_str(&mut out, store_id);
    codec::write_str(&mut out, author_key_id);
    codec::write_u8(&mut out, kind_class as u8);
    codec::write_bytes(&mut out, ciphertext);
    out.extend_from_slice(ciphertext_digest);
    out
}

pub fn compute_op_id(preimage: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_OP_ID);
    hasher.update(preimage);
    hex::encode(hasher.finalize())
}

fn sign_message(preimage: &[u8], op_id: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN_SIGN);
    out.extend_from_slice(preimage);
    codec::write_str(&mut out, op_id);
    out
}

fn encode_outer_bytes(outer: &OuterOp) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    codec::write_u8(&mut out, outer.format);
    codec::write_str(&mut out, &outer.store_id);
    codec::write_str(&mut out, &outer.op_id);
    codec::write_str(&mut out, &outer.author_key_id);
    codec::write_u8(&mut out, outer.kind_class as u8);
    codec::write_bytes(&mut out, &outer.ciphertext);
    out.extend_from_slice(&outer.ciphertext_digest);
    out.extend_from_slice(&outer.signature);
    out
}

pub fn decode_outer_bytes(raw: &[u8]) -> Result<OuterOp> {
    let mut r = Reader::new(raw);
    let magic = r.take(8)?;
    if magic != MAGIC {
        return Err(Error::envelope("bad magic"));
    }
    let format = r.u8()?;
    if format != FORMAT_DRAFT {
        return Err(Error::UnknownFormat(format));
    }
    let store_id = r.string()?;
    let op_id = r.string()?;
    let author_key_id = r.string()?;
    let kind_class =
        KindClass::from_u8(r.u8()?).ok_or_else(|| Error::envelope("bad kind_class"))?;
    let ciphertext = r.bytes()?.to_vec();
    let ciphertext_digest = r.fixed::<32>()?;
    let signature = r.fixed::<64>()?;
    if r.remaining() != 0 {
        return Err(Error::envelope("trailing outer bytes"));
    }
    Ok(OuterOp {
        format,
        store_id,
        op_id,
        author_key_id,
        kind_class,
        ciphertext,
        ciphertext_digest,
        signature,
    })
}

pub fn seal_op(
    store_id: &str,
    identity: &DeviceIdentity,
    inner: InnerOp,
    recipients: &[age::x25519::Recipient],
) -> Result<VerifiedOp> {
    if inner.author_key_id != identity.key_id {
        return Err(Error::msg("inner author must match sealing identity"));
    }
    if inner.hlc.author_key_id != identity.key_id {
        return Err(Error::msg("hlc author must match sealing identity"));
    }
    let kind_class = inner.kind.class();
    let plaintext = encode_inner(&inner);
    let ciphertext = encrypt_to_recipients(&plaintext, recipients)?;
    let digest = ciphertext_digest(&ciphertext);
    let preimage = unsigned_preimage(
        FORMAT_DRAFT,
        store_id,
        &identity.key_id,
        kind_class,
        &ciphertext,
        &digest,
    );
    let op_id = compute_op_id(&preimage);
    let signature = identity.sign(&sign_message(&preimage, &op_id));
    let outer = OuterOp {
        format: FORMAT_DRAFT,
        store_id: store_id.to_string(),
        op_id,
        author_key_id: identity.key_id.clone(),
        kind_class,
        ciphertext,
        ciphertext_digest: digest,
        signature,
    };
    let raw = encode_outer_bytes(&outer);
    Ok(VerifiedOp { outer, inner, raw })
}

pub fn verify_and_decrypt(
    raw: &[u8],
    store_id: &str,
    author: &DevicePublic,
    identity: &DeviceIdentity,
) -> Result<VerifiedOp> {
    let outer = verify_outer_only(raw, store_id, author)?;
    let plaintext = decrypt_with_identity(&outer.ciphertext, identity)?;
    let inner = decode_inner(&plaintext)?;
    if inner.author_key_id != outer.author_key_id {
        return Err(Error::envelope("inner/outer author mismatch"));
    }
    if inner.kind.class() != outer.kind_class {
        return Err(Error::envelope("kind_class mismatch"));
    }
    Ok(VerifiedOp {
        outer,
        inner,
        raw: raw.to_vec(),
    })
}

/// Decode and check outer integrity without decrypting (relay ingest).
pub fn verify_outer_only(raw: &[u8], store_id: &str, author: &DevicePublic) -> Result<OuterOp> {
    let outer = decode_outer_bytes(raw)?;
    if outer.store_id != store_id {
        return Err(Error::envelope("store_id mismatch"));
    }
    if outer.author_key_id != author.key_id {
        return Err(Error::envelope("author_key_id mismatch"));
    }
    let expected_digest = ciphertext_digest(&outer.ciphertext);
    if expected_digest != outer.ciphertext_digest {
        return Err(Error::envelope("ciphertext digest mismatch"));
    }
    let preimage = unsigned_preimage(
        outer.format,
        &outer.store_id,
        &outer.author_key_id,
        outer.kind_class,
        &outer.ciphertext,
        &outer.ciphertext_digest,
    );
    if compute_op_id(&preimage) != outer.op_id {
        return Err(Error::envelope("op_id mismatch"));
    }
    let verifying = crate::identity::verifying_key_from_bytes(&author.verifying_key)?;
    verify_signature(
        &verifying,
        &sign_message(&preimage, &outer.op_id),
        &outer.signature,
    )?;
    Ok(outer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_device;
    use crate::types::OpKind;

    fn sample_inner(id: &DeviceIdentity, parents: Vec<String>, value: &[u8]) -> InnerOp {
        InnerOp {
            kind: OpKind::Put,
            item: "demo/dev/API_KEY".into(),
            parents,
            frontier: vec![],
            hlc: Hlc {
                wall_ms: 1,
                counter: 0,
                author_key_id: id.key_id.clone(),
            },
            value: Some(value.to_vec()),
            author_key_id: id.key_id.clone(),
            recipients_epoch: "epoch-1".into(),
            member_id: None,
            member_role: None,
            age_recipient: None,
            verifying_key: None,
            policy_blob: None,
        }
    }

    #[test]
    fn seal_verify_round_trip() {
        let id = generate_device();
        let recipients = vec![id.age_recipient()];
        let sealed = seal_op(
            "plektra",
            &id,
            sample_inner(&id, vec![], b"secret-a"),
            &recipients,
        )
        .unwrap();
        let verified = verify_and_decrypt(&sealed.raw, "plektra", &id.public(), &id).unwrap();
        assert_eq!(
            verified.inner.value.as_deref(),
            Some(b"secret-a".as_slice())
        );
        assert_eq!(verified.outer.op_id, sealed.outer.op_id);
    }

    #[test]
    fn op_id_excludes_itself_and_signature() {
        let id = generate_device();
        let recipients = vec![id.age_recipient()];
        let sealed = seal_op("plektra", &id, sample_inner(&id, vec![], b"x"), &recipients).unwrap();
        let outer = decode_outer_bytes(&sealed.raw).unwrap();
        let preimage = unsigned_preimage(
            outer.format,
            &outer.store_id,
            &outer.author_key_id,
            outer.kind_class,
            &outer.ciphertext,
            &outer.ciphertext_digest,
        );
        assert_eq!(compute_op_id(&preimage), outer.op_id);
        // Signing covers op_id; recomputing op_id never needs the signature bytes.
        assert_eq!(outer.signature.len(), 64);
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let id = generate_device();
        let recipients = vec![id.age_recipient()];
        let mut sealed =
            seal_op("plektra", &id, sample_inner(&id, vec![], b"x"), &recipients).unwrap();
        let idx = MAGIC.len() + 20;
        sealed.raw[idx] ^= 0xff;
        assert!(verify_and_decrypt(&sealed.raw, "plektra", &id.public(), &id).is_err());
    }
}
