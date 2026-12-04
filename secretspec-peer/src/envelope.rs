//! Draft format-0 envelope (spec b5db7df2): clear signed causal metadata;
//! age encrypts secret values only.

use crate::codec::{self, Reader};
use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, DevicePublic, verify_signature};
use crate::types::{
    AdminBody, FORMAT_DRAFT, Hlc, InnerOp, KindClass, MAGIC, OpKind, OuterOp, VerifiedOp,
};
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

fn write_string_list(out: &mut Vec<u8>, values: &[String]) {
    codec::write_u32(out, values.len() as u32);
    for value in values {
        codec::write_str(out, value);
    }
}

fn read_string_list(r: &mut Reader<'_>) -> Result<Vec<String>> {
    let count = r.u32()? as usize;
    // Do not trust `count` for allocation: a forged length could OOM before
    // decoding fails. Cap and grow by push; decode errors stop the loop.
    const MAX_STRING_LIST: usize = 65_536;
    if count > MAX_STRING_LIST {
        return Err(Error::envelope("string list too long"));
    }
    let mut out = Vec::new();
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
        _ => Err(Error::envelope("bad optional string")),
    }
}

fn write_admin_body(out: &mut Vec<u8>, body: &Option<AdminBody>) {
    match body {
        None => codec::write_u8(out, 0),
        Some(b) => {
            codec::write_u8(out, 1);
            write_opt_str(out, b.member_id.as_deref());
            write_opt_str(out, b.member_role.as_deref());
            write_opt_str(out, b.age_recipient.as_deref());
            match &b.verifying_key {
                Some(k) => {
                    codec::write_u8(out, 1);
                    out.extend_from_slice(k);
                }
                None => codec::write_u8(out, 0),
            }
            match &b.policy_blob {
                Some(p) => {
                    codec::write_u8(out, 1);
                    codec::write_bytes(out, p);
                }
                None => codec::write_u8(out, 0),
            }
        }
    }
}

fn read_admin_body(r: &mut Reader<'_>) -> Result<Option<AdminBody>> {
    match r.u8()? {
        0 => Ok(None),
        1 => {
            let member_id = read_opt_str(r)?;
            let member_role = read_opt_str(r)?;
            let age_recipient = read_opt_str(r)?;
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
            Ok(Some(AdminBody {
                member_id,
                member_role,
                age_recipient,
                verifying_key,
                policy_blob,
            }))
        }
        _ => Err(Error::envelope("bad admin_body tag")),
    }
}

/// Unsigned clear preimage excluding `op_id` and `signature`.
pub fn unsigned_preimage(
    format: u8,
    store_id: &str,
    author_key_id: &str,
    kind_class: KindClass,
    kind: OpKind,
    item: &str,
    parents: &[String],
    frontier: &[String],
    hlc: &Hlc,
    recipients_epoch: &str,
    admin_body: &Option<AdminBody>,
    ciphertext: &[u8],
    ciphertext_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    codec::write_u8(&mut out, format);
    codec::write_str(&mut out, store_id);
    codec::write_str(&mut out, author_key_id);
    codec::write_u8(&mut out, kind_class as u8);
    codec::write_str(&mut out, kind.as_str());
    codec::write_str(&mut out, item);
    write_string_list(&mut out, parents);
    write_string_list(&mut out, frontier);
    codec::write_u64(&mut out, hlc.wall_ms as u64);
    codec::write_u32(&mut out, hlc.counter);
    codec::write_str(&mut out, &hlc.author_key_id);
    codec::write_str(&mut out, recipients_epoch);
    write_admin_body(&mut out, admin_body);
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

fn encode_value_payload(author_key_id: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    codec::write_str(&mut out, author_key_id);
    codec::write_bytes(&mut out, value);
    out
}

fn decode_value_payload(bytes: &[u8]) -> Result<(String, Vec<u8>)> {
    let mut r = Reader::new(bytes);
    let author = r.string()?;
    let value = r.bytes()?.to_vec();
    if r.remaining() != 0 {
        return Err(Error::envelope("trailing value payload"));
    }
    Ok((author, value))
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

fn encode_outer_bytes(outer: &OuterOp) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    let preimage = unsigned_preimage(
        outer.format,
        &outer.store_id,
        &outer.author_key_id,
        outer.kind_class,
        outer.kind,
        &outer.item,
        &outer.parents,
        &outer.frontier,
        &outer.hlc,
        &outer.recipients_epoch,
        &outer.admin_body,
        &outer.ciphertext,
        &outer.ciphertext_digest,
    );
    out.extend_from_slice(&preimage);
    codec::write_str(&mut out, &outer.op_id);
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
    let author_key_id = r.string()?;
    let kind_class =
        KindClass::from_u8(r.u8()?).ok_or_else(|| Error::envelope("bad kind_class"))?;
    let kind = OpKind::parse(&r.string()?).ok_or_else(|| Error::envelope("bad kind"))?;
    let item = r.string()?;
    let parents = read_string_list(&mut r)?;
    let frontier = read_string_list(&mut r)?;
    let wall_ms = r.u64()? as i64;
    let counter = r.u32()?;
    let hlc_author = r.string()?;
    let recipients_epoch = r.string()?;
    let admin_body = read_admin_body(&mut r)?;
    let ciphertext = r.bytes()?.to_vec();
    let ciphertext_digest = r.fixed::<32>()?;
    let op_id = r.string()?;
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
        kind,
        item,
        parents,
        frontier,
        hlc: Hlc {
            wall_ms,
            counter,
            author_key_id: hlc_author,
        },
        recipients_epoch,
        admin_body,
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
    let ciphertext = if let Some(ref value) = inner.value {
        let payload = encode_value_payload(&identity.key_id, value);
        encrypt_to_recipients(&payload, recipients)?
    } else {
        Vec::new()
    };
    let digest = ciphertext_digest(&ciphertext);
    let preimage = unsigned_preimage(
        FORMAT_DRAFT,
        store_id,
        &identity.key_id,
        kind_class,
        inner.kind,
        &inner.item,
        &inner.parents,
        &inner.frontier,
        &inner.hlc,
        &inner.recipients_epoch,
        &inner.admin_body,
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
        kind: inner.kind,
        item: inner.item.clone(),
        parents: inner.parents.clone(),
        frontier: inner.frontier.clone(),
        hlc: inner.hlc.clone(),
        recipients_epoch: inner.recipients_epoch.clone(),
        admin_body: inner.admin_body.clone(),
        ciphertext,
        ciphertext_digest: digest,
        signature,
    };
    let raw = encode_outer_bytes(&outer);
    Ok(VerifiedOp { outer, inner, raw })
}

/// Integrity-verify using a historical verifying key (may be a former member).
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
        outer.kind,
        &outer.item,
        &outer.parents,
        &outer.frontier,
        &outer.hlc,
        &outer.recipients_epoch,
        &outer.admin_body,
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
    if outer.kind.class() != outer.kind_class {
        return Err(Error::envelope("kind_class mismatch"));
    }
    Ok(outer)
}

pub fn verify_and_decrypt(
    raw: &[u8],
    store_id: &str,
    author: &DevicePublic,
    identity: &DeviceIdentity,
) -> Result<VerifiedOp> {
    let outer = verify_outer_only(raw, store_id, author)?;
    let value = if outer.ciphertext.is_empty() {
        None
    } else {
        let plaintext = decrypt_with_identity(&outer.ciphertext, identity)?;
        let (inner_author, value) = decode_value_payload(&plaintext)?;
        if inner_author != outer.author_key_id {
            return Err(Error::envelope("inner/outer author mismatch"));
        }
        Some(value)
    };
    let inner = InnerOp {
        kind: outer.kind,
        item: outer.item.clone(),
        parents: outer.parents.clone(),
        frontier: outer.frontier.clone(),
        hlc: outer.hlc.clone(),
        value,
        author_key_id: outer.author_key_id.clone(),
        recipients_epoch: outer.recipients_epoch.clone(),
        admin_body: outer.admin_body.clone(),
    };
    Ok(VerifiedOp {
        outer,
        inner,
        raw: raw.to_vec(),
    })
}

/// Build VerifiedOp from integrity-verified outer without decrypting.
pub fn verified_from_outer(outer: OuterOp, raw: Vec<u8>) -> VerifiedOp {
    let inner = InnerOp {
        kind: outer.kind,
        item: outer.item.clone(),
        parents: outer.parents.clone(),
        frontier: outer.frontier.clone(),
        hlc: outer.hlc.clone(),
        value: None,
        author_key_id: outer.author_key_id.clone(),
        recipients_epoch: outer.recipients_epoch.clone(),
        admin_body: outer.admin_body.clone(),
    };
    VerifiedOp { outer, inner, raw }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_device;

    fn sample_put(id: &DeviceIdentity, parents: Vec<String>, value: &[u8]) -> InnerOp {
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
            admin_body: None,
        }
    }

    #[test]
    fn seal_verify_round_trip_and_clear_parents() {
        let id = generate_device();
        let recipients = vec![id.age_recipient()];
        let sealed = seal_op(
            "plektra",
            &id,
            sample_put(&id, vec![], b"secret-a"),
            &recipients,
        )
        .unwrap();
        let outer = decode_outer_bytes(&sealed.raw).unwrap();
        assert_eq!(outer.kind, OpKind::Put);
        assert_eq!(outer.item, "demo/dev/API_KEY");
        assert!(outer.parents.is_empty());
        let verified = verify_and_decrypt(&sealed.raw, "plektra", &id.public(), &id).unwrap();
        assert_eq!(
            verified.inner.value.as_deref(),
            Some(b"secret-a".as_slice())
        );
    }

    #[test]
    fn admin_op_has_empty_ciphertext() {
        let id = generate_device();
        let sealed = seal_op(
            "plektra",
            &id,
            InnerOp {
                kind: OpKind::MemberAdd,
                item: "_admin/members/m1".into(),
                parents: vec![],
                frontier: vec![],
                hlc: Hlc {
                    wall_ms: 1,
                    counter: 0,
                    author_key_id: id.key_id.clone(),
                },
                value: None,
                author_key_id: id.key_id.clone(),
                recipients_epoch: "epoch-1".into(),
                admin_body: Some(AdminBody {
                    member_id: Some("m1".into()),
                    member_role: Some("admin".into()),
                    age_recipient: Some(id.public().age_recipient),
                    verifying_key: Some(id.public().verifying_key),
                    policy_blob: None,
                }),
            },
            &[id.age_recipient()],
        )
        .unwrap();
        assert!(sealed.outer.ciphertext.is_empty());
        let outer = verify_outer_only(&sealed.raw, "plektra", &id.public()).unwrap();
        assert_eq!(outer.admin_body.unwrap().member_id.as_deref(), Some("m1"));
    }

    #[test]
    fn string_list_rejects_huge_declared_count() {
        let mut bytes = Vec::new();
        crate::codec::write_u32(&mut bytes, 10_000_000);
        let mut r = crate::codec::Reader::new(&bytes);
        let err = super::read_string_list(&mut r).unwrap_err();
        assert!(err.to_string().contains("too long"));
    }

    #[test]
    fn op_id_excludes_itself_and_signature() {
        let id = generate_device();
        let sealed = seal_op(
            "plektra",
            &id,
            sample_put(&id, vec![], b"x"),
            &[id.age_recipient()],
        )
        .unwrap();
        let outer = decode_outer_bytes(&sealed.raw).unwrap();
        let preimage = unsigned_preimage(
            outer.format,
            &outer.store_id,
            &outer.author_key_id,
            outer.kind_class,
            outer.kind,
            &outer.item,
            &outer.parents,
            &outer.frontier,
            &outer.hlc,
            &outer.recipients_epoch,
            &outer.admin_body,
            &outer.ciphertext,
            &outer.ciphertext_digest,
        );
        assert_eq!(compute_op_id(&preimage), outer.op_id);
    }
}
