use crate::identity::KeyId;

pub const FORMAT_DRAFT: u8 = 0;
pub const REVISION_PREFIX: &str = "peer0:";
pub const MAGIC: &[u8; 8] = b"PEEROP0\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KindClass {
    Item = 0,
    Admin = 1,
}

impl KindClass {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Item),
            1 => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    Put,
    Delete,
    MemberAdd,
    MemberRemove,
    PolicySet,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Delete => "delete",
            Self::MemberAdd => "member_add",
            Self::MemberRemove => "member_remove",
            Self::PolicySet => "policy_set",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "put" => Some(Self::Put),
            "delete" => Some(Self::Delete),
            "member_add" => Some(Self::MemberAdd),
            "member_remove" => Some(Self::MemberRemove),
            "policy_set" => Some(Self::PolicySet),
            _ => None,
        }
    }

    pub fn class(self) -> KindClass {
        match self {
            Self::Put | Self::Delete => KindClass::Item,
            Self::MemberAdd | Self::MemberRemove | Self::PolicySet => KindClass::Admin,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hlc {
    pub wall_ms: i64,
    pub counter: u32,
    pub author_key_id: KeyId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerOp {
    pub kind: OpKind,
    pub item: String,
    /// Same-item heads at write time.
    pub parents: Vec<String>,
    /// Store-wide heads across all items (including `_admin/…`) at write time.
    pub frontier: Vec<String>,
    pub hlc: Hlc,
    pub value: Option<Vec<u8>>,
    pub author_key_id: KeyId,
    pub recipients_epoch: String,
    /// For member_add / member_remove: member id and role payload.
    pub member_id: Option<String>,
    pub member_role: Option<String>,
    pub age_recipient: Option<String>,
    pub verifying_key: Option<[u8; 32]>,
    /// For policy_set: JSON-ish simple encoding of grants.
    pub policy_blob: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OuterOp {
    pub format: u8,
    pub store_id: String,
    pub op_id: String,
    pub author_key_id: KeyId,
    pub kind_class: KindClass,
    pub ciphertext: Vec<u8>,
    pub ciphertext_digest: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOp {
    pub outer: OuterOp,
    pub inner: InnerOp,
    /// Raw envelope bytes (including signature), for relay export.
    pub raw: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    Fail,
    Newest,
}

impl ConflictPolicy {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "fail" => Some(Self::Fail),
            "newest" => Some(Self::Newest),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemState {
    Missing,
    Value {
        op_id: String,
        value: Vec<u8>,
        author_key_id: KeyId,
        hlc: Hlc,
    },
    Tombstone {
        op_id: String,
        author_key_id: KeyId,
        hlc: Hlc,
    },
    Conflict {
        heads: Vec<HeadView>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadView {
    pub op_id: String,
    pub author_key_id: KeyId,
    pub hlc: Hlc,
    pub deleted: bool,
    pub value: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberRole {
    Admin,
    Member,
    Ci,
}

impl MemberRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Ci => "ci",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            "ci" => Some(Self::Ci),
            _ => None,
        }
    }
}

pub fn admin_member_item(member_id: &str) -> String {
    format!("_admin/members/{member_id}")
}

pub fn admin_policy_item() -> String {
    "_admin/policy".to_string()
}

pub fn revision_for(op_id: &str) -> String {
    format!("{REVISION_PREFIX}{op_id}")
}
