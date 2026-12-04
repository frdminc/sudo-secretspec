use crate::identity::KeyId;

pub const FORMAT_DRAFT: u8 = 0;
pub const REVISION_PREFIX: &str = "peer0:";
/// Draft format-0 magic after clear-metadata redesign (spec b5db7df2).
pub const MAGIC: &[u8; 8] = b"PEEROP1\0";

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

/// Clear admin payload (not secret). Required so every replica can apply the admin DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminBody {
    pub member_id: Option<String>,
    pub member_role: Option<String>,
    pub age_recipient: Option<String>,
    pub verifying_key: Option<[u8; 32]>,
    pub policy_blob: Option<Vec<u8>>,
}

/// Logical op used by the replica (clear metadata + optional decrypted value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerOp {
    pub kind: OpKind,
    pub item: String,
    pub parents: Vec<String>,
    pub frontier: Vec<String>,
    pub hlc: Hlc,
    pub value: Option<Vec<u8>>,
    pub author_key_id: KeyId,
    pub recipients_epoch: String,
    pub admin_body: Option<AdminBody>,
}

impl InnerOp {
    pub fn member_id(&self) -> Option<&str> {
        self.admin_body
            .as_ref()
            .and_then(|a| a.member_id.as_deref())
    }

    pub fn member_role(&self) -> Option<&str> {
        self.admin_body
            .as_ref()
            .and_then(|a| a.member_role.as_deref())
    }

    pub fn age_recipient(&self) -> Option<&str> {
        self.admin_body
            .as_ref()
            .and_then(|a| a.age_recipient.as_deref())
    }

    pub fn verifying_key(&self) -> Option<[u8; 32]> {
        self.admin_body.as_ref().and_then(|a| a.verifying_key)
    }

    pub fn policy_blob(&self) -> Option<&[u8]> {
        self.admin_body
            .as_ref()
            .and_then(|a| a.policy_blob.as_deref())
    }
}

/// Wire clear metadata including ciphertext fields (before/after op_id + signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OuterOp {
    pub format: u8,
    pub store_id: String,
    pub op_id: String,
    pub author_key_id: KeyId,
    pub kind_class: KindClass,
    pub kind: OpKind,
    pub item: String,
    pub parents: Vec<String>,
    pub frontier: Vec<String>,
    pub hlc: Hlc,
    pub recipients_epoch: String,
    pub admin_body: Option<AdminBody>,
    pub ciphertext: Vec<u8>,
    pub ciphertext_digest: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOp {
    pub outer: OuterOp,
    pub inner: InnerOp,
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
