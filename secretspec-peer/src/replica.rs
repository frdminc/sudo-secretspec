//! Local SQLite replica: schema, import, heads, materialization, membership.

use crate::causality::{OpMeta, RevokeRelation, classify_revoke};
use crate::envelope::{
    decode_outer_bytes, seal_op, verified_from_outer, verify_and_decrypt, verify_outer_only,
};
use crate::error::{Error, Result};
use crate::identity::{DeviceIdentity, DevicePublic, KeyId};
use crate::policy::{StorePolicy, split_item};
use crate::types::{
    AdminBody, ConflictPolicy, HeadView, Hlc, InnerOp, ItemState, MemberRole, OpKind, VerifiedOp,
    admin_member_item, admin_policy_item, revision_for,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Replica {
    path: PathBuf,
    store_id: String,
    conn: Connection,
    identity: DeviceIdentity,
    /// Known device publics keyed by key_id (current + historical).
    devices: HashMap<KeyId, DevicePublic>,
    conflict_policy: ConflictPolicy,
}

#[derive(Clone, Debug)]
pub struct MemberRecord {
    pub member_id: String,
    pub role: MemberRole,
    pub key_id: KeyId,
    pub age_recipient: String,
    pub verifying_key: [u8; 32],
    pub active: bool,
    pub add_op_id: String,
    pub remove_op_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportDisposition {
    Applied,
    Buffered,
    Quarantined,
    RejectedPostRevoke,
    RejectedUnauthorized,
    Duplicate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClassifyOutcome {
    Relation(Option<RevokeRelation>),
    /// A remove's frontier still references ops we have not ingested.
    NeedFrontier,
}

impl Replica {
    pub fn init(path: impl AsRef<Path>, store_id: &str, identity: DeviceIdentity) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        ensure_private_parents(&path)?;
        let conn = Connection::open(&path)?;
        configure_connection(&conn)?;
        restrict_file(&path)?;
        let mut replica = Self {
            path,
            store_id: store_id.to_string(),
            conn,
            devices: HashMap::new(),
            identity,
            conflict_policy: ConflictPolicy::Fail,
        };
        replica.migrate()?;
        let pub_dev = replica.identity.public();
        replica
            .devices
            .insert(replica.identity.key_id.clone(), pub_dev.clone());
        // Bootstrap historical registry with local device (spec §4.6).
        replica.persist_device_key(&pub_dev, "bootstrap")?;
        replica.conn.execute(
            "INSERT OR REPLACE INTO local_meta(key, value) VALUES ('store_id', ?1), ('device_key_id', ?2)",
            params![store_id, replica.identity.key_id],
        )?;
        let member_id = format!("member:{}", &replica.identity.key_id[..16]);
        replica.append_member_add(&member_id, MemberRole::Admin)?;
        Ok(replica)
    }

    pub fn open(
        path: impl AsRef<Path>,
        identity: DeviceIdentity,
        known_devices: impl IntoIterator<Item = DevicePublic>,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open(&path)?;
        configure_connection(&conn)?;
        restrict_file(&path)?;
        let store_id: String = conn.query_row(
            "SELECT value FROM local_meta WHERE key = 'store_id'",
            [],
            |row| row.get(0),
        )?;
        let mut devices = HashMap::new();
        devices.insert(identity.key_id.clone(), identity.public());
        for device in known_devices {
            devices.insert(device.key_id.clone(), device);
        }
        let mut replica = Self {
            path,
            store_id,
            conn,
            identity,
            devices,
            conflict_policy: ConflictPolicy::Fail,
        };
        replica.migrate()?;
        replica.reload_devices_from_registry()?;
        Ok(replica)
    }

    /// Create an empty replica for a joining member (no genesis `member_add`).
    /// The joiner then pulls ops from the relay, including the admin genesis.
    pub fn bootstrap_empty(
        path: impl AsRef<Path>,
        store_id: &str,
        identity: DeviceIdentity,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        ensure_private_parents(&path)?;
        let conn = Connection::open(&path)?;
        configure_connection(&conn)?;
        restrict_file(&path)?;
        let mut replica = Self {
            path,
            store_id: store_id.to_string(),
            conn,
            devices: HashMap::new(),
            identity,
            conflict_policy: ConflictPolicy::Fail,
        };
        replica.migrate()?;
        let pub_dev = replica.identity.public();
        replica
            .devices
            .insert(replica.identity.key_id.clone(), pub_dev.clone());
        replica.persist_device_key(&pub_dev, "bootstrap")?;
        replica.conn.execute(
            "INSERT OR REPLACE INTO local_meta(key, value) VALUES ('store_id', ?1), ('device_key_id', ?2)",
            params![store_id, replica.identity.key_id],
        )?;
        Ok(replica)
    }

    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    pub fn set_conflict_policy(&mut self, policy: ConflictPolicy) {
        self.conflict_policy = policy;
    }

    pub fn register_device(&mut self, device: DevicePublic) -> Result<()> {
        let expected = crate::identity::key_id_from_verifying(&device.verifying_key);
        if device.key_id != expected {
            return Err(Error::msg(
                "device key_id does not match verifying_key fingerprint",
            ));
        }
        if let Some(existing) = self.devices.get(&device.key_id) {
            if existing.verifying_key != device.verifying_key {
                return Err(Error::msg(
                    "device key_id already bound to a different verifying_key",
                ));
            }
        }
        if let Some(stored) = self.lookup_device(&device.key_id)? {
            if stored.verifying_key != device.verifying_key {
                return Err(Error::msg(
                    "historical device_keys entry disagrees with supplied verifying_key",
                ));
            }
        }
        self.devices.insert(device.key_id.clone(), device);
        Ok(())
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS local_meta (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS ops (
              op_id TEXT PRIMARY KEY,
              item TEXT NOT NULL,
              kind TEXT NOT NULL,
              author_key_id TEXT NOT NULL,
              kind_class INTEGER NOT NULL,
              raw BLOB NOT NULL,
              deleted INTEGER NOT NULL,
              wall_ms INTEGER NOT NULL,
              counter INTEGER NOT NULL,
              recipients_epoch TEXT NOT NULL,
              member_id TEXT,
              quarantined INTEGER NOT NULL DEFAULT 0,
              rejected INTEGER NOT NULL DEFAULT 0
            ) STRICT;
            CREATE TABLE IF NOT EXISTS op_parents (
              op_id TEXT NOT NULL,
              parent_id TEXT NOT NULL,
              PRIMARY KEY (op_id, parent_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS op_frontier (
              op_id TEXT NOT NULL,
              frontier_id TEXT NOT NULL,
              PRIMARY KEY (op_id, frontier_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS buffered (
              op_id TEXT PRIMARY KEY,
              raw BLOB NOT NULL,
              author_key_id TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS members (
              member_id TEXT PRIMARY KEY,
              role TEXT NOT NULL,
              key_id TEXT NOT NULL,
              age_recipient TEXT NOT NULL,
              verifying_key BLOB NOT NULL,
              active INTEGER NOT NULL,
              add_op_id TEXT NOT NULL,
              remove_op_id TEXT
            ) STRICT;
            CREATE TABLE IF NOT EXISTS device_keys (
              key_id TEXT PRIMARY KEY,
              age_recipient TEXT NOT NULL,
              verifying_key BLOB NOT NULL,
              added_by_op_id TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS member_key_bindings (
              member_id TEXT NOT NULL,
              key_id TEXT NOT NULL,
              add_op_id TEXT NOT NULL,
              PRIMARY KEY (member_id, key_id)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS values_mat (
              item TEXT PRIMARY KEY,
              state TEXT NOT NULL,
              op_id TEXT,
              value BLOB,
              author_key_id TEXT,
              wall_ms INTEGER,
              counter INTEGER,
              deleted INTEGER NOT NULL DEFAULT 0
            ) STRICT;
            CREATE TABLE IF NOT EXISTS quarantine (
              op_id TEXT PRIMARY KEY,
              item TEXT NOT NULL,
              reason TEXT NOT NULL,
              remove_op_id TEXT
            ) STRICT;
            CREATE TABLE IF NOT EXISTS policy_mat (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              blob BLOB NOT NULL,
              op_id TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS op_recipients (
              op_id TEXT NOT NULL,
              key_id TEXT NOT NULL,
              PRIMARY KEY (op_id, key_id)
            ) STRICT;
            ",
        )?;
        Ok(())
    }

    fn persist_device_key(&self, device: &DevicePublic, added_by_op_id: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO device_keys(key_id, age_recipient, verifying_key, added_by_op_id)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                device.key_id,
                device.age_recipient,
                device.verifying_key.as_slice(),
                added_by_op_id,
            ],
        )?;
        Ok(())
    }

    pub fn current_frontier(&self) -> Result<Vec<String>> {
        let mut set = BTreeSet::new();
        let mut stmt = self.conn.prepare(
            "SELECT o.op_id FROM ops o
             WHERE o.quarantined = 0 AND o.rejected = 0
               AND NOT EXISTS (
                 SELECT 1 FROM op_parents p
                 JOIN ops c ON c.op_id = p.op_id
                 WHERE p.parent_id = o.op_id
                   AND c.item = o.item
                   AND c.quarantined = 0 AND c.rejected = 0
               )",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for row in rows {
            set.insert(row?);
        }
        Ok(set.into_iter().collect())
    }

    pub fn heads_for_item(&self, item: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT o.op_id FROM ops o
             WHERE o.item = ?1 AND o.quarantined = 0 AND o.rejected = 0
               AND NOT EXISTS (
                 SELECT 1 FROM op_parents p
                 JOIN ops c ON c.op_id = p.op_id
                 WHERE p.parent_id = o.op_id
                   AND c.item = o.item
                   AND c.quarantined = 0 AND c.rejected = 0
               )
             ORDER BY o.op_id",
        )?;
        let rows = stmt.query_map(params![item], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn next_hlc(&self) -> Result<Hlc> {
        let wall_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let max: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(wall_ms), 0) FROM ops WHERE author_key_id = ?1",
                params![self.identity.key_id],
                |row| row.get(0),
            )
            .unwrap_or(0);
        let (wall_ms, counter) = if wall_ms > max {
            (wall_ms, 0)
        } else {
            let counter: u32 = self.conn.query_row(
                "SELECT COALESCE(MAX(counter), 0) FROM ops
                 WHERE author_key_id = ?1 AND wall_ms = ?2",
                params![self.identity.key_id, max],
                |row| row.get(0),
            )?;
            (max, counter.saturating_add(1))
        };
        Ok(Hlc {
            wall_ms,
            counter,
            author_key_id: self.identity.key_id.clone(),
        })
    }

    fn recipients_for_write(&self) -> Result<Vec<age::x25519::Recipient>> {
        self.recipients_for_item_keys(&[])
    }

    /// Recipients for an item put: policy readers∪writers for the profile, plus
    /// every active admin. With no matching policy, every active member.
    fn recipient_key_ids_for_item(&self, item: &str) -> Result<Vec<KeyId>> {
        let policy = self.current_policy()?;
        let profile = split_item(item).map(|(_, profile, _)| profile);
        let mut key_ids = BTreeSet::new();

        let mut stmt = self
            .conn
            .prepare("SELECT member_id, key_id, role FROM members WHERE active = 1")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let members: Vec<_> = rows.collect::<std::result::Result<_, _>>()?;

        if let Some(profile) = profile {
            if let Some(rule) = policy.rule_for_profile(profile) {
                let allowed: HashSet<&str> = rule
                    .readers
                    .iter()
                    .chain(rule.writers.iter())
                    .map(String::as_str)
                    .collect();
                for (member_id, key_id, role) in &members {
                    if role == "admin" || allowed.contains(member_id.as_str()) {
                        key_ids.insert(key_id.clone());
                    }
                }
            } else {
                for (_member_id, key_id, _role) in &members {
                    key_ids.insert(key_id.clone());
                }
            }
        } else {
            for (_member_id, key_id, _role) in &members {
                key_ids.insert(key_id.clone());
            }
        }

        if key_ids.is_empty() {
            key_ids.insert(self.identity.key_id.clone());
        }
        Ok(key_ids.into_iter().collect())
    }

    fn recipients_for_item_keys(&self, key_ids: &[KeyId]) -> Result<Vec<age::x25519::Recipient>> {
        if key_ids.is_empty() {
            let mut out = Vec::new();
            let mut stmt = self
                .conn
                .prepare("SELECT age_recipient FROM members WHERE active = 1")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let s = row?;
                let recipient: age::x25519::Recipient = s
                    .parse()
                    .map_err(|e| Error::crypto(format!("bad recipient: {e}")))?;
                out.push(recipient);
            }
            if out.is_empty() {
                out.push(self.identity.age_recipient());
            }
            return Ok(out);
        }
        let mut out = Vec::new();
        for key_id in key_ids {
            let age: Option<String> = self
                .conn
                .query_row(
                    "SELECT age_recipient FROM members WHERE key_id = ?1 AND active = 1",
                    params![key_id],
                    |row| row.get(0),
                )
                .optional()?;
            let age = match age {
                Some(a) => a,
                None => match self.lookup_device(key_id)? {
                    Some(d) => d.age_recipient,
                    None => continue,
                },
            };
            let recipient: age::x25519::Recipient = age
                .parse()
                .map_err(|e| Error::crypto(format!("bad recipient: {e}")))?;
            out.push(recipient);
        }
        if out.is_empty() {
            out.push(self.identity.age_recipient());
        }
        Ok(out)
    }

    fn record_op_recipients(&self, op_id: &str, key_ids: &[KeyId]) -> Result<()> {
        for key_id in key_ids {
            self.conn.execute(
                "INSERT OR IGNORE INTO op_recipients(op_id, key_id) VALUES (?1, ?2)",
                params![op_id, key_id],
            )?;
        }
        Ok(())
    }

    fn item_write_inner(
        &self,
        kind: OpKind,
        item: &str,
        value: Option<Vec<u8>>,
    ) -> Result<InnerOp> {
        let parents = if kind == OpKind::Delete {
            self.heads_for_item(item)?
        } else if kind == OpKind::Put {
            self.heads_for_item(item)?
        } else {
            Vec::new()
        };
        Ok(InnerOp {
            kind,
            item: item.to_string(),
            parents,
            frontier: self.current_frontier()?,
            hlc: self.next_hlc()?,
            value,
            author_key_id: self.identity.key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body: None,
        })
    }

    pub fn put(&mut self, item: &str, value: &[u8]) -> Result<VerifiedOp> {
        self.ensure_can_write(item)?;
        let key_ids = self.recipient_key_ids_for_item(item)?;
        let inner = self.item_write_inner(OpKind::Put, item, Some(value.to_vec()))?;
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &self.recipients_for_item_keys(&key_ids)?,
        )?;
        self.import_verified(sealed.clone())?;
        self.record_op_recipients(&sealed.outer.op_id, &key_ids)?;
        Ok(sealed)
    }

    pub fn delete(&mut self, item: &str) -> Result<Option<VerifiedOp>> {
        self.ensure_can_write(item)?;
        let heads = self.heads_for_item(item)?;
        if heads.is_empty() {
            return Ok(None);
        }
        if heads.len() == 1 {
            let deleted: i64 = self.conn.query_row(
                "SELECT deleted FROM ops WHERE op_id = ?1",
                params![heads[0]],
                |row| row.get(0),
            )?;
            if deleted == 1 {
                return Ok(None);
            }
        }
        let mut inner = self.item_write_inner(OpKind::Delete, item, None)?;
        inner.parents = heads;
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &self.recipients_for_write()?,
        )?;
        self.import_verified(sealed.clone())?;
        Ok(Some(sealed))
    }

    pub fn resolve_keep(&mut self, item: &str, keep_op_id: &str) -> Result<VerifiedOp> {
        let heads = self.heads_for_item(item)?;
        if !heads.iter().any(|h| h == keep_op_id) {
            return Err(Error::msg("keep_op_id is not a current head"));
        }
        let view = self.head_view(item, keep_op_id)?;
        if view.deleted {
            return self
                .delete(item)?
                .ok_or_else(|| Error::msg("resolve delete produced no op"));
        }
        let value = view
            .value
            .ok_or_else(|| Error::msg("missing value for keep head"))?;
        self.ensure_can_write(item)?;
        let key_ids = self.recipient_key_ids_for_item(item)?;
        let mut inner = self.item_write_inner(OpKind::Put, item, Some(value))?;
        inner.parents = heads;
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &self.recipients_for_item_keys(&key_ids)?,
        )?;
        self.import_verified(sealed.clone())?;
        self.record_op_recipients(&sealed.outer.op_id, &key_ids)?;
        Ok(sealed)
    }

    fn member_admin_inner(
        &self,
        kind: OpKind,
        member_id: &str,
        role: Option<MemberRole>,
        device: Option<&DevicePublic>,
    ) -> Result<InnerOp> {
        let item = admin_member_item(member_id);
        let parents = self.heads_for_item(&item)?;
        let frontier = self.current_frontier()?;
        let admin_body = Some(AdminBody {
            member_id: Some(member_id.to_string()),
            member_role: role.map(|r| r.as_str().to_string()),
            age_recipient: device.map(|d| d.age_recipient.clone()),
            verifying_key: device.map(|d| d.verifying_key),
            policy_blob: None,
        });
        Ok(InnerOp {
            kind,
            item,
            parents,
            frontier,
            hlc: self.next_hlc()?,
            value: None,
            author_key_id: self.identity.key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body,
        })
    }

    fn append_member_add(&mut self, member_id: &str, role: MemberRole) -> Result<VerifiedOp> {
        let pub_dev = self.identity.public();
        let inner =
            self.member_admin_inner(OpKind::MemberAdd, member_id, Some(role), Some(&pub_dev))?;
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &[self.identity.age_recipient()],
        )?;
        self.import_verified(sealed.clone())?;
        Ok(sealed)
    }

    pub fn add_member(
        &mut self,
        member_id: &str,
        role: MemberRole,
        device: &DevicePublic,
    ) -> Result<VerifiedOp> {
        self.ensure_admin()?;
        self.register_device(device.clone())?;
        let inner =
            self.member_admin_inner(OpKind::MemberAdd, member_id, Some(role), Some(device))?;
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &self.recipients_for_write()?,
        )?;
        self.import_verified(sealed.clone())?;
        Ok(sealed)
    }

    pub fn remove_member(&mut self, member_id: &str) -> Result<VerifiedOp> {
        self.ensure_admin()?;
        let inner = self.member_admin_inner(OpKind::MemberRemove, member_id, None, None)?;
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &self.recipients_for_write()?,
        )?;
        self.import_verified(sealed.clone())?;
        Ok(sealed)
    }

    pub fn set_policy(&mut self, policy: &StorePolicy) -> Result<VerifiedOp> {
        self.ensure_admin()?;
        let item = admin_policy_item();
        let parents = self.heads_for_item(&item)?;
        let blob = policy.encode()?;
        let inner = InnerOp {
            kind: OpKind::PolicySet,
            item,
            parents,
            frontier: self.current_frontier()?,
            hlc: self.next_hlc()?,
            value: None,
            author_key_id: self.identity.key_id.clone(),
            recipients_epoch: "local".into(),
            admin_body: Some(AdminBody {
                member_id: None,
                member_role: None,
                age_recipient: None,
                verifying_key: None,
                policy_blob: Some(blob),
            }),
        };
        let sealed = seal_op(
            &self.store_id,
            &self.identity,
            inner,
            &self.recipients_for_write()?,
        )?;
        self.import_verified(sealed.clone())?;
        Ok(sealed)
    }

    pub fn current_policy(&self) -> Result<StorePolicy> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT blob FROM policy_mat WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()?;
        match blob {
            Some(bytes) => StorePolicy::decode(&bytes),
            None => Ok(StorePolicy::default()),
        }
    }

    pub fn list_members(&self) -> Result<Vec<MemberRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_id, role, key_id, age_recipient, verifying_key, active, add_op_id, remove_op_id
             FROM members ORDER BY member_id",
        )?;
        let rows = stmt.query_map([], |row| {
            let verifying_key: Vec<u8> = row.get(4)?;
            let mut key = [0u8; 32];
            if verifying_key.len() == 32 {
                key.copy_from_slice(&verifying_key);
            }
            let active: i64 = row.get(5)?;
            Ok(MemberRecord {
                member_id: row.get(0)?,
                role: MemberRole::parse(&row.get::<_, String>(1)?).unwrap_or(MemberRole::Member),
                key_id: row.get(2)?,
                age_recipient: row.get(3)?,
                verifying_key: key,
                active: active == 1,
                add_op_id: row.get(6)?,
                remove_op_id: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Item addresses whose ciphertext epochs included this member's key.
    pub fn rotation_debt(&self, member_id: &str) -> Result<Vec<String>> {
        let key_ids: Vec<String> = {
            let mut stmt = self.conn.prepare(
                "SELECT key_id FROM member_key_bindings WHERE member_id = ?1
                 UNION
                 SELECT key_id FROM members WHERE member_id = ?1",
            )?;
            let rows = stmt.query_map(params![member_id], |row| row.get::<_, String>(0))?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(row?);
            }
            ids
        };
        let mut items = BTreeSet::new();
        for key_id in key_ids {
            let mut stmt = self.conn.prepare(
                "SELECT DISTINCT o.item
                 FROM op_recipients r
                 JOIN ops o ON o.op_id = r.op_id
                 WHERE r.key_id = ?1
                   AND o.kind = 'put'
                   AND o.item NOT LIKE '_admin/%'
                 ORDER BY o.item",
            )?;
            let rows = stmt.query_map(params![key_id], |row| row.get::<_, String>(0))?;
            for row in rows {
                items.insert(row?);
            }
        }
        Ok(items.into_iter().collect())
    }

    pub fn list_conflicts(&self) -> Result<Vec<(String, Vec<HeadView>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT item FROM ops
             WHERE quarantined = 0 AND rejected = 0 AND item NOT LIKE '_admin/%'
             ORDER BY item",
        )?;
        let items: Vec<String> = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::new();
        for item in items {
            if let ItemState::Conflict { heads } = self.get(&item)? {
                out.push((item, heads));
            }
        }
        Ok(out)
    }

    pub fn list_log(&self) -> Result<Vec<(String, String, String, i64, u32)>> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id, item, kind, wall_ms, counter, author_key_id FROM ops
             WHERE quarantined = 0 AND rejected = 0
             ORDER BY wall_ms, counter, op_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, u32>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (op_id, item, kind, wall, counter, author) = row?;
            let _ = op_id;
            out.push((item, kind, author, wall, counter));
        }
        Ok(out)
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM local_meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO local_meta(key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn export_all_raw_with_ids(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT op_id, raw FROM ops ORDER BY op_id")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn unpushed_op_ids(&self, remote_ids: &HashSet<String>) -> Result<Vec<String>> {
        let local = self.known_op_ids()?;
        let mut missing: Vec<_> = local
            .into_iter()
            .filter(|id| !remote_ids.contains(id))
            .collect();
        missing.sort();
        Ok(missing)
    }

    /// Import using a known author public key (tests / callers with explicit key).
    pub fn import_raw(&mut self, raw: &[u8], author: &DevicePublic) -> Result<ImportDisposition> {
        self.register_device(author.clone())?;
        // Prefer the historical registry binding when present.
        let author = self
            .lookup_device(&author.key_id)?
            .unwrap_or_else(|| author.clone());
        let verified = self.verify_incoming(raw, &author)?;
        self.import_verified(verified)
    }

    /// Import by looking up `author_key_id` in the historical device-key registry.
    pub fn import_bytes(&mut self, raw: &[u8]) -> Result<ImportDisposition> {
        let outer = decode_outer_bytes(raw)?;
        let author = self
            .lookup_device(&outer.author_key_id)?
            .ok_or_else(|| Error::msg(format!("unknown author key {}", outer.author_key_id)))?;
        let verified = self.verify_incoming(raw, &author)?;
        self.import_verified(verified)
    }

    fn verify_incoming(&self, raw: &[u8], author: &DevicePublic) -> Result<VerifiedOp> {
        let outer = verify_outer_only(raw, &self.store_id, author)?;
        if outer.ciphertext.is_empty() {
            return Ok(verified_from_outer(outer, raw.to_vec()));
        }
        // Prefer decrypt when local identity is a recipient; fall back to
        // clear-metadata-only verified op if decrypt fails (e.g. revoked reader).
        match verify_and_decrypt(raw, &self.store_id, author, &self.identity) {
            Ok(v) => Ok(v),
            Err(_) => Ok(verified_from_outer(outer, raw.to_vec())),
        }
    }

    fn lookup_device(&self, key_id: &str) -> Result<Option<DevicePublic>> {
        if let Some(d) = self.devices.get(key_id) {
            return Ok(Some(d.clone()));
        }
        let row: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT age_recipient, verifying_key FROM device_keys WHERE key_id = ?1",
                params![key_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(age_recipient, verifying_key)| {
            if verifying_key.len() != 32 {
                return None;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&verifying_key);
            Some(DevicePublic {
                key_id: key_id.to_string(),
                age_recipient,
                verifying_key: key,
            })
        }))
    }

    pub fn import_verified(&mut self, op: VerifiedOp) -> Result<ImportDisposition> {
        let exists: Option<String> = self
            .conn
            .query_row(
                "SELECT op_id FROM ops WHERE op_id = ?1",
                params![op.outer.op_id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_some() {
            // Replay membership materialization if a prior crash committed the
            // op row without side effects (Bugbot: committed ops skip replay).
            if matches!(
                op.inner.kind,
                OpKind::MemberAdd | OpKind::MemberRemove | OpKind::PolicySet
            ) {
                if matches!(op.inner.kind, OpKind::PolicySet) {
                    self.rematerialize_policy()?;
                } else if let Some(member_id) = op.inner.member_id() {
                    if matches!(op.inner.kind, OpKind::MemberAdd) {
                        let _ = self.record_member_add_bindings(&op);
                    }
                    self.rematerialize_member(member_id)?;
                }
            }
            return Ok(ImportDisposition::Duplicate);
        }

        for parent in &op.inner.parents {
            if !self.op_ready(parent)? {
                return self.buffer_op(&op);
            }
        }
        // Frontier ids must be present so cross-DAG classification is not
        // starved by shuffled delivery (Codex P2).
        for fid in &op.inner.frontier {
            if !self.op_exists(fid)? {
                return self.buffer_op(&op);
            }
        }

        if !self.authorize_imported_op(&op)? {
            return self.insert_rejected(&op, ImportDisposition::RejectedUnauthorized);
        }

        let mut disposition = ImportDisposition::Applied;
        let mut quarantined = 0i64;
        let mut rejected = 0i64;

        if matches!(op.inner.kind, OpKind::Put | OpKind::Delete) {
            match self.classify_against_removes(&op)? {
                ClassifyOutcome::NeedFrontier => return self.buffer_op(&op),
                ClassifyOutcome::Relation(Some(RevokeRelation::PostRevoke)) => {
                    rejected = 1;
                    disposition = ImportDisposition::RejectedPostRevoke;
                }
                ClassifyOutcome::Relation(Some(RevokeRelation::Concurrent)) => {
                    quarantined = 1;
                    disposition = ImportDisposition::Quarantined;
                }
                ClassifyOutcome::Relation(Some(RevokeRelation::PreRevoke))
                | ClassifyOutcome::Relation(None) => {}
            }
        }

        // Insert op row + membership side effects in one transaction.
        self.commit_op_and_side_effects(&op, quarantined, rejected)?;

        if matches!(op.inner.kind, OpKind::MemberRemove) && rejected == 0 && quarantined == 0 {
            if let Some(member_id) = op.inner.member_id() {
                self.reclassify_writes_after_remove(member_id, &op.outer.op_id)?;
            }
        }
        self.drain_buffered()?;
        self.revisit_quarantine_after_graph_change()?;
        Ok(disposition)
    }

    fn buffer_op(&self, op: &VerifiedOp) -> Result<ImportDisposition> {
        self.conn.execute(
            "INSERT OR REPLACE INTO buffered(op_id, raw, author_key_id) VALUES (?1, ?2, ?3)",
            params![op.outer.op_id, op.raw, op.outer.author_key_id],
        )?;
        Ok(ImportDisposition::Buffered)
    }

    fn insert_rejected(
        &mut self,
        op: &VerifiedOp,
        disposition: ImportDisposition,
    ) -> Result<ImportDisposition> {
        self.commit_op_and_side_effects(op, 0, 1)?;
        Ok(disposition)
    }

    fn commit_op_and_side_effects(
        &mut self,
        op: &VerifiedOp,
        quarantined: i64,
        rejected: i64,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO ops(
                op_id, item, kind, author_key_id, kind_class, raw, deleted,
                wall_ms, counter, recipients_epoch, member_id, quarantined, rejected
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                op.outer.op_id,
                op.inner.item,
                op.inner.kind.as_str(),
                op.outer.author_key_id,
                op.outer.kind_class as i64,
                op.raw,
                if op.inner.kind == OpKind::Delete {
                    1
                } else {
                    0
                },
                op.inner.hlc.wall_ms,
                op.inner.hlc.counter,
                op.inner.recipients_epoch,
                op.inner.member_id(),
                quarantined,
                rejected,
            ],
        )?;
        for parent in &op.inner.parents {
            tx.execute(
                "INSERT INTO op_parents(op_id, parent_id) VALUES (?1, ?2)",
                params![op.outer.op_id, parent],
            )?;
        }
        for fid in &op.inner.frontier {
            tx.execute(
                "INSERT INTO op_frontier(op_id, frontier_id) VALUES (?1, ?2)",
                params![op.outer.op_id, fid],
            )?;
        }
        if quarantined == 1 {
            tx.execute(
                "INSERT OR REPLACE INTO quarantine(op_id, item, reason, remove_op_id)
                 VALUES (?1, ?2, 'concurrent_revoke', NULL)",
                params![op.outer.op_id, op.inner.item],
            )?;
        }
        tx.commit()?;

        if rejected == 0 && quarantined == 0 {
            self.apply_side_effects(op)?;
            self.rematerialize_item(&op.inner.item)?;
        }
        Ok(())
    }

    fn op_exists(&self, op_id: &str) -> Result<bool> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT op_id FROM ops WHERE op_id = ?1",
                params![op_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn op_ready(&self, op_id: &str) -> Result<bool> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT op_id FROM ops WHERE op_id = ?1 AND rejected = 0",
                params![op_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn active_member_count(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM members WHERE active = 1", [], |row| {
                row.get(0)
            })
            .map_err(Into::into)
    }

    fn active_role_for_key(&self, key_id: &str) -> Result<Option<MemberRole>> {
        let role: Option<String> = self
            .conn
            .query_row(
                "SELECT role FROM members WHERE key_id = ?1 AND active = 1",
                params![key_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(role.and_then(|r| MemberRole::parse(&r)))
    }

    fn known_member_key(&self, key_id: &str) -> Result<bool> {
        Ok(!self.member_ids_for_key(key_id)?.is_empty())
    }

    /// Authorize an imported op. Genesis `member_add` (empty parents, no
    /// active members yet) is the only exception to admin/writer checks.
    fn authorize_imported_op(&self, op: &VerifiedOp) -> Result<bool> {
        let genesis = matches!(op.inner.kind, OpKind::MemberAdd)
            && op.inner.parents.is_empty()
            && self.active_member_count()? == 0;
        if genesis {
            return Ok(true);
        }

        let role = self.active_role_for_key(&op.outer.author_key_id)?;
        match op.inner.kind {
            OpKind::MemberAdd | OpKind::MemberRemove | OpKind::PolicySet => {
                Ok(matches!(role, Some(MemberRole::Admin)))
            }
            OpKind::Put | OpKind::Delete => match role {
                Some(MemberRole::Admin) | Some(MemberRole::Member) => Ok(true),
                Some(MemberRole::Ci) => Ok(false),
                None => {
                    // Inactive / removed members may still have concurrent or
                    // pre-revoke writes; classify_against_removes decides.
                    // Never-members are unauthorized.
                    self.known_member_key(&op.outer.author_key_id)
                }
            },
        }
    }

    fn classify_against_removes(&self, op: &VerifiedOp) -> Result<ClassifyOutcome> {
        let author = &op.outer.author_key_id;
        // Historical bindings survive member_id key overwrite / re-add.
        let member_ids = self.member_ids_for_key(author)?;
        if member_ids.is_empty() {
            return Ok(ClassifyOutcome::Relation(None));
        }
        let mut remove_ops = Vec::new();
        for member_id in &member_ids {
            remove_ops.extend(self.remove_ops_for_member(member_id)?);
        }
        if remove_ops.is_empty() {
            return Ok(ClassifyOutcome::Relation(None));
        }
        for rm in &remove_ops {
            let frontier = self.frontier_of(rm)?;
            for fid in &frontier {
                if !self.op_exists(fid)? {
                    return Ok(ClassifyOutcome::NeedFrontier);
                }
            }
        }
        let graph = self.load_op_meta()?;
        let mut saw_concurrent = false;
        let mut all_pre = true;
        for rm in &remove_ops {
            let mut g = graph.clone();
            g.insert(
                op.outer.op_id.clone(),
                OpMeta {
                    item: op.inner.item.clone(),
                    parents: op.inner.parents.clone(),
                    frontier: op.inner.frontier.clone(),
                },
            );
            match classify_revoke(&op.outer.op_id, rm, &g) {
                RevokeRelation::PostRevoke => {
                    return Ok(ClassifyOutcome::Relation(Some(RevokeRelation::PostRevoke)));
                }
                RevokeRelation::Concurrent => {
                    saw_concurrent = true;
                    all_pre = false;
                }
                RevokeRelation::PreRevoke => {}
            }
        }
        if saw_concurrent {
            Ok(ClassifyOutcome::Relation(Some(RevokeRelation::Concurrent)))
        } else if all_pre {
            Ok(ClassifyOutcome::Relation(Some(RevokeRelation::PreRevoke)))
        } else {
            Ok(ClassifyOutcome::Relation(None))
        }
    }

    fn member_ids_for_key(&self, key_id: &str) -> Result<Vec<String>> {
        let mut set = BTreeSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT member_id FROM member_key_bindings WHERE key_id = ?1")?;
        let rows = stmt.query_map(params![key_id], |row| row.get::<_, String>(0))?;
        for row in rows {
            set.insert(row?);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT member_id FROM members WHERE key_id = ?1")?;
        let rows = stmt.query_map(params![key_id], |row| row.get::<_, String>(0))?;
        for row in rows {
            set.insert(row?);
        }
        Ok(set.into_iter().collect())
    }

    fn remove_ops_for_member(&self, member_id: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id FROM ops WHERE kind = 'member_remove' AND member_id = ?1
             AND quarantined = 0 AND rejected = 0",
        )?;
        let rows = stmt.query_map(params![member_id], |row| row.get(0))?;
        let mut v = Vec::new();
        for row in rows {
            v.push(row?);
        }
        Ok(v)
    }

    fn frontier_of(&self, op_id: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT frontier_id FROM op_frontier WHERE op_id = ?1")?;
        let rows = stmt.query_map(params![op_id], |row| row.get(0))?;
        let mut v = Vec::new();
        for row in rows {
            v.push(row?);
        }
        Ok(v)
    }

    /// When a removal arrives after a concurrent local write, reclassify that
    /// member's already-applied puts/deletes so delivery order cannot leave
    /// revoked writes visible (Codex P1).
    fn reclassify_writes_after_remove(
        &mut self,
        member_id: &str,
        remove_op_id: &str,
    ) -> Result<()> {
        let key_id: Option<String> = self
            .conn
            .query_row(
                "SELECT key_id FROM members WHERE member_id = ?1",
                params![member_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(key_id) = key_id else {
            return Ok(());
        };
        let candidates: Vec<(String, String)> = {
            let mut stmt = self.conn.prepare(
                "SELECT op_id, item FROM ops
                 WHERE author_key_id = ?1
                   AND kind IN ('put', 'delete')
                   AND quarantined = 0 AND rejected = 0",
            )?;
            let rows = stmt.query_map(params![key_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut v = Vec::new();
            for row in rows {
                v.push(row?);
            }
            v
        };
        let graph = self.load_op_meta()?;
        let mut touched = BTreeSet::new();
        for (op_id, item) in candidates {
            match classify_revoke(&op_id, remove_op_id, &graph) {
                RevokeRelation::PreRevoke => {}
                RevokeRelation::PostRevoke => {
                    self.conn.execute(
                        "UPDATE ops SET rejected = 1 WHERE op_id = ?1",
                        params![op_id],
                    )?;
                    self.conn
                        .execute("DELETE FROM quarantine WHERE op_id = ?1", params![op_id])?;
                    touched.insert(item);
                }
                RevokeRelation::Concurrent => {
                    self.conn.execute(
                        "UPDATE ops SET quarantined = 1 WHERE op_id = ?1",
                        params![op_id],
                    )?;
                    self.conn.execute(
                        "INSERT OR REPLACE INTO quarantine(op_id, item, reason, remove_op_id)
                         VALUES (?1, ?2, 'concurrent_revoke', ?3)",
                        params![op_id, item, remove_op_id],
                    )?;
                    touched.insert(item);
                }
            }
        }
        for item in touched {
            self.rematerialize_item(&item)?;
        }
        Ok(())
    }

    fn revisit_quarantine_after_graph_change(&mut self) -> Result<()> {
        let quarantined: Vec<(String, String, Vec<u8>, String)> = {
            let mut stmt = self.conn.prepare(
                "SELECT q.op_id, q.item, o.raw, o.author_key_id
                 FROM quarantine q JOIN ops o ON o.op_id = q.op_id
                 WHERE o.quarantined = 1 AND o.rejected = 0",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
            let mut v = Vec::new();
            for row in rows {
                v.push(row?);
            }
            v
        };
        for (op_id, item, raw, author_key_id) in quarantined {
            let Some(author) = self.lookup_device(&author_key_id)? else {
                continue;
            };
            let Ok(verified) = self.verify_incoming(&raw, &author) else {
                continue;
            };
            match self.classify_against_removes(&verified)? {
                ClassifyOutcome::NeedFrontier => {}
                ClassifyOutcome::Relation(Some(RevokeRelation::PreRevoke))
                | ClassifyOutcome::Relation(None) => {
                    self.conn.execute(
                        "UPDATE ops SET quarantined = 0 WHERE op_id = ?1",
                        params![op_id],
                    )?;
                    self.conn
                        .execute("DELETE FROM quarantine WHERE op_id = ?1", params![op_id])?;
                    self.apply_side_effects(&verified)?;
                    self.rematerialize_item(&item)?;
                }
                ClassifyOutcome::Relation(Some(RevokeRelation::PostRevoke)) => {
                    self.conn.execute(
                        "UPDATE ops SET quarantined = 0, rejected = 1 WHERE op_id = ?1",
                        params![op_id],
                    )?;
                    self.conn
                        .execute("DELETE FROM quarantine WHERE op_id = ?1", params![op_id])?;
                    self.rematerialize_item(&item)?;
                }
                ClassifyOutcome::Relation(Some(RevokeRelation::Concurrent)) => {}
            }
        }
        Ok(())
    }

    fn load_op_meta(&self) -> Result<HashMap<String, OpMeta>> {
        let mut map = HashMap::new();
        let mut stmt = self
            .conn
            .prepare("SELECT op_id, item FROM ops WHERE rejected = 0")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (op_id, item) = row?;
            map.insert(
                op_id,
                OpMeta {
                    item,
                    parents: Vec::new(),
                    frontier: Vec::new(),
                },
            );
        }
        let mut stmt = self
            .conn
            .prepare("SELECT op_id, parent_id FROM op_parents")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (op_id, parent) = row?;
            if let Some(meta) = map.get_mut(&op_id) {
                meta.parents.push(parent);
            }
        }
        let mut stmt = self
            .conn
            .prepare("SELECT op_id, frontier_id FROM op_frontier")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (op_id, fid) = row?;
            if let Some(meta) = map.get_mut(&op_id) {
                meta.frontier.push(fid);
            }
        }
        Ok(map)
    }

    fn record_member_add_bindings(&mut self, op: &VerifiedOp) -> Result<()> {
        let member_id = op
            .inner
            .member_id()
            .ok_or_else(|| Error::msg("member_add missing member_id"))?
            .to_string();
        let age_recipient = op
            .inner
            .age_recipient()
            .ok_or_else(|| Error::msg("member_add missing recipient"))?
            .to_string();
        let verifying_key = op
            .inner
            .verifying_key()
            .ok_or_else(|| Error::msg("member_add missing verifying_key"))?;
        let key_id = crate::identity::key_id_from_verifying(&verifying_key);
        let device = DevicePublic {
            key_id: key_id.clone(),
            age_recipient: age_recipient.clone(),
            verifying_key,
        };
        self.devices.insert(key_id.clone(), device.clone());
        self.persist_device_key(&device, &op.outer.op_id)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO member_key_bindings(member_id, key_id, add_op_id)
             VALUES (?1, ?2, ?3)",
            params![member_id, key_id, op.outer.op_id],
        )?;
        Ok(())
    }

    fn apply_side_effects(&mut self, op: &VerifiedOp) -> Result<()> {
        match op.inner.kind {
            OpKind::MemberAdd => {
                self.record_member_add_bindings(op)?;
                let member_id = op
                    .inner
                    .member_id()
                    .ok_or_else(|| Error::msg("member_add missing member_id"))?;
                self.rematerialize_member(member_id)?;
            }
            OpKind::MemberRemove => {
                let member_id = op
                    .inner
                    .member_id()
                    .ok_or_else(|| Error::msg("member_remove missing member_id"))?;
                // Do NOT delete from device_keys / member_key_bindings.
                self.rematerialize_member(member_id)?;
            }
            OpKind::PolicySet => {
                self.rematerialize_policy()?;
            }
            _ => {}
        }
        Ok(())
    }

    fn rematerialize_policy(&self) -> Result<()> {
        let item = admin_policy_item();
        let heads = self.heads_for_item(&item)?;
        if heads.is_empty() {
            self.conn.execute("DELETE FROM policy_mat", [])?;
            return Ok(());
        }
        if heads.len() > 1 {
            // Concurrent policy heads: fail closed — clear materialized policy.
            self.conn.execute("DELETE FROM policy_mat", [])?;
            return Ok(());
        }
        let raw: Vec<u8> = self.conn.query_row(
            "SELECT raw FROM ops WHERE op_id = ?1",
            params![heads[0]],
            |row| row.get(0),
        )?;
        let author_key: String = self.conn.query_row(
            "SELECT author_key_id FROM ops WHERE op_id = ?1",
            params![heads[0]],
            |row| row.get(0),
        )?;
        let author = self
            .lookup_device(&author_key)?
            .ok_or_else(|| Error::msg("unknown policy author"))?;
        let verified = self.verify_incoming(&raw, &author)?;
        let blob = verified
            .inner
            .policy_blob()
            .ok_or_else(|| Error::msg("policy_set missing blob"))?
            .to_vec();
        // Validate decode.
        let _ = StorePolicy::decode(&blob)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO policy_mat(id, blob, op_id) VALUES (1, ?1, ?2)",
            params![blob, heads[0]],
        )?;
        Ok(())
    }

    /// Materialize `members` from the unique admin-item head. Concurrent heads
    /// do not last-writer-win: the member is marked inactive until resolved.
    fn rematerialize_member(&mut self, member_id: &str) -> Result<()> {
        let item = admin_member_item(member_id);
        let heads = self.heads_for_item(&item)?;
        if heads.is_empty() {
            self.conn.execute(
                "DELETE FROM members WHERE member_id = ?1",
                params![member_id],
            )?;
            return Ok(());
        }
        if heads.len() > 1 {
            // Conservative: concurrent membership → inactive until resolve.
            self.conn.execute(
                "UPDATE members SET active = 0 WHERE member_id = ?1",
                params![member_id],
            )?;
            return Ok(());
        }
        let head = &heads[0];
        let (kind, raw): (String, Vec<u8>) = self.conn.query_row(
            "SELECT kind, raw FROM ops WHERE op_id = ?1",
            params![head],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if kind == "member_remove" {
            self.conn.execute(
                "UPDATE members SET active = 0, remove_op_id = ?1 WHERE member_id = ?2",
                params![head, member_id],
            )?;
            // Ensure a row exists even if add was never materialized.
            let exists: Option<String> = self
                .conn
                .query_row(
                    "SELECT member_id FROM members WHERE member_id = ?1",
                    params![member_id],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                // Synthesize inactive stub from bindings if available.
                let bind: Option<(String, String, Vec<u8>)> = self
                    .conn
                    .query_row(
                        "SELECT b.key_id, d.age_recipient, d.verifying_key
                         FROM member_key_bindings b
                         JOIN device_keys d ON d.key_id = b.key_id
                         WHERE b.member_id = ?1
                         ORDER BY b.add_op_id DESC LIMIT 1",
                        params![member_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                if let Some((key_id, age_recipient, verifying_key)) = bind {
                    self.conn.execute(
                        "INSERT INTO members(member_id, role, key_id, age_recipient, verifying_key, active, add_op_id, remove_op_id)
                         VALUES (?1, 'member', ?2, ?3, ?4, 0, ?5, ?6)",
                        params![
                            member_id,
                            key_id,
                            age_recipient,
                            verifying_key,
                            head,
                            head
                        ],
                    )?;
                }
            }
            return Ok(());
        }
        if kind != "member_add" {
            return Ok(());
        }
        let author_key: String = self.conn.query_row(
            "SELECT author_key_id FROM ops WHERE op_id = ?1",
            params![head],
            |row| row.get(0),
        )?;
        let author = self
            .lookup_device(&author_key)?
            .ok_or_else(|| Error::msg(format!("unknown author {author_key}")))?;
        let verified = self.verify_incoming(&raw, &author)?;
        let role = MemberRole::parse(
            verified
                .inner
                .member_role()
                .ok_or_else(|| Error::msg("member_add missing role"))?,
        )
        .ok_or_else(|| Error::msg("bad role"))?;
        let age_recipient = verified
            .inner
            .age_recipient()
            .ok_or_else(|| Error::msg("member_add missing recipient"))?
            .to_string();
        let verifying_key = verified
            .inner
            .verifying_key()
            .ok_or_else(|| Error::msg("member_add missing verifying_key"))?;
        let key_id = crate::identity::key_id_from_verifying(&verifying_key);
        self.conn.execute(
            "INSERT INTO members(member_id, role, key_id, age_recipient, verifying_key, active, add_op_id, remove_op_id)
             VALUES (?1,?2,?3,?4,?5,1,?6,NULL)
             ON CONFLICT(member_id) DO UPDATE SET
               role=excluded.role, key_id=excluded.key_id,
               age_recipient=excluded.age_recipient, verifying_key=excluded.verifying_key,
               active=1, add_op_id=excluded.add_op_id, remove_op_id=NULL",
            params![
                member_id,
                role.as_str(),
                key_id,
                age_recipient,
                verifying_key.as_slice(),
                head,
            ],
        )?;
        Ok(())
    }

    fn rematerialize_item(&self, item: &str) -> Result<()> {
        if item.starts_with("_admin/") {
            self.conn
                .execute("DELETE FROM values_mat WHERE item = ?1", params![item])?;
            return Ok(());
        }
        let heads = self.heads_for_item(item)?;
        if heads.is_empty() {
            self.conn
                .execute("DELETE FROM values_mat WHERE item = ?1", params![item])?;
            return Ok(());
        }
        if heads.len() == 1 {
            let op_id = &heads[0];
            let (deleted, author, wall, counter, kind): (i64, String, i64, u32, String) =
                self.conn.query_row(
                    "SELECT deleted, author_key_id, wall_ms, counter, kind FROM ops WHERE op_id = ?1",
                    params![op_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
                )?;
            if deleted == 1 || kind == "delete" {
                self.conn.execute(
                    "INSERT OR REPLACE INTO values_mat(item, state, op_id, value, author_key_id, wall_ms, counter, deleted)
                     VALUES (?1, 'tombstone', ?2, NULL, ?3, ?4, ?5, 1)",
                    params![item, op_id, author, wall, counter],
                )?;
            } else if kind == "put" {
                let raw: Vec<u8> = self.conn.query_row(
                    "SELECT raw FROM ops WHERE op_id = ?1",
                    params![op_id],
                    |row| row.get(0),
                )?;
                let author_pub = self
                    .lookup_device(&author)?
                    .ok_or_else(|| Error::msg(format!("unknown author {author}")))?;
                let verified = self.verify_incoming(&raw, &author_pub)?;
                match verified.inner.value {
                    Some(value) => {
                        self.conn.execute(
                            "INSERT OR REPLACE INTO values_mat(item, state, op_id, value, author_key_id, wall_ms, counter, deleted)
                             VALUES (?1, 'value', ?2, ?3, ?4, ?5, ?6, 0)",
                            params![item, op_id, value, author, wall, counter],
                        )?;
                    }
                    None => {
                        // Integrity-verified put this identity cannot decrypt.
                        // Keep causal history; plaintext materialization stays empty.
                        self.conn.execute(
                            "INSERT OR REPLACE INTO values_mat(item, state, op_id, value, author_key_id, wall_ms, counter, deleted)
                             VALUES (?1, 'sealed', ?2, NULL, ?3, ?4, ?5, 0)",
                            params![item, op_id, author, wall, counter],
                        )?;
                    }
                }
            }
            return Ok(());
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO values_mat(item, state, op_id, value, author_key_id, wall_ms, counter, deleted)
             VALUES (?1, 'conflict', NULL, NULL, NULL, NULL, NULL, 0)",
            params![item],
        )?;
        Ok(())
    }

    fn drain_buffered(&mut self) -> Result<()> {
        loop {
            let pending: Vec<(String, Vec<u8>, String)> = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT op_id, raw, author_key_id FROM buffered")?;
                let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
                let mut v = Vec::new();
                for row in rows {
                    v.push(row?);
                }
                v
            };
            if pending.is_empty() {
                break;
            }
            let mut progressed = false;
            for (op_id, raw, author_key_id) in pending {
                let author = match self.lookup_device(&author_key_id)? {
                    Some(a) => a,
                    None => continue,
                };
                let verified = self.verify_incoming(&raw, &author)?;
                let mut ready = true;
                for parent in &verified.inner.parents {
                    if !self.op_ready(parent)? {
                        ready = false;
                        break;
                    }
                }
                if ready {
                    for fid in &verified.inner.frontier {
                        if !self.op_exists(fid)? {
                            ready = false;
                            break;
                        }
                    }
                }
                if !ready {
                    continue;
                }
                // Remove from buffer only after a successful import so a failed
                // classify/insert cannot drop the only copy (Bugbot).
                // Delete first to avoid re-entrant drain seeing the same row,
                // then restore on failure if the op was not committed.
                self.conn
                    .execute("DELETE FROM buffered WHERE op_id = ?1", params![op_id])?;
                match self.import_verified(verified) {
                    Ok(_) => {
                        progressed = true;
                    }
                    Err(e) => {
                        if !self.op_exists(&op_id)? {
                            self.conn.execute(
                                "INSERT OR REPLACE INTO buffered(op_id, raw, author_key_id)
                                 VALUES (?1, ?2, ?3)",
                                params![op_id, raw, author_key_id],
                            )?;
                        }
                        return Err(e);
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(())
    }

    pub fn get(&self, item: &str) -> Result<ItemState> {
        let heads = self.heads_for_item(item)?;
        if heads.is_empty() {
            return Ok(ItemState::Missing);
        }
        if heads.len() > 1 {
            let mut views = Vec::new();
            for op_id in &heads {
                views.push(self.head_view(item, op_id)?);
            }
            if self.conflict_policy == ConflictPolicy::Newest {
                views.sort_by(|a, b| {
                    (a.hlc.wall_ms, a.hlc.counter, &a.author_key_id).cmp(&(
                        b.hlc.wall_ms,
                        b.hlc.counter,
                        &b.author_key_id,
                    ))
                });
                let winner = views.last().expect("non-empty");
                if winner.deleted {
                    return Ok(ItemState::Tombstone {
                        op_id: winner.op_id.clone(),
                        author_key_id: winner.author_key_id.clone(),
                        hlc: winner.hlc.clone(),
                    });
                }
                return Ok(ItemState::Value {
                    op_id: winner.op_id.clone(),
                    value: winner.value.clone().unwrap_or_default(),
                    author_key_id: winner.author_key_id.clone(),
                    hlc: winner.hlc.clone(),
                });
            }
            return Ok(ItemState::Conflict { heads: views });
        }
        let view = self.head_view(item, &heads[0])?;
        if view.deleted {
            Ok(ItemState::Tombstone {
                op_id: view.op_id,
                author_key_id: view.author_key_id,
                hlc: view.hlc,
            })
        } else if let Some(value) = view.value {
            Ok(ItemState::Value {
                op_id: view.op_id,
                value,
                author_key_id: view.author_key_id,
                hlc: view.hlc,
            })
        } else {
            // Integrity-verified put whose ciphertext this identity cannot
            // decrypt (outside the reader grant) — not found for this caller.
            Ok(ItemState::Missing)
        }
    }

    fn head_view(&self, item: &str, op_id: &str) -> Result<HeadView> {
        let (deleted, author, wall, counter): (i64, String, i64, u32) = self.conn.query_row(
            "SELECT deleted, author_key_id, wall_ms, counter FROM ops WHERE op_id = ?1",
            params![op_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let value = if deleted == 1 {
            None
        } else {
            let raw: Vec<u8> = self.conn.query_row(
                "SELECT raw FROM ops WHERE op_id = ?1",
                params![op_id],
                |row| row.get(0),
            )?;
            let author_pub = self
                .lookup_device(&author)?
                .ok_or_else(|| Error::msg(format!("unknown author {author}")))?;
            let verified = self.verify_incoming(&raw, &author_pub)?;
            verified.inner.value
        };
        let _ = item;
        Ok(HeadView {
            op_id: op_id.to_string(),
            author_key_id: author.clone(),
            hlc: Hlc {
                wall_ms: wall,
                counter,
                author_key_id: author,
            },
            deleted: deleted == 1,
            value,
        })
    }

    pub fn get_value_or_conflict(&self, item: &str) -> Result<(Vec<u8>, String)> {
        match self.get(item)? {
            ItemState::Value { value, op_id, .. } => Ok((value, revision_for(&op_id))),
            ItemState::Conflict { heads } => Err(Error::Conflict {
                item: item.to_string(),
                heads: heads.len(),
            }),
            ItemState::Tombstone { .. } | ItemState::Missing => {
                Err(Error::msg(format!("missing item {item}")))
            }
        }
    }

    pub fn list_quarantine(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT op_id, item FROM quarantine ORDER BY op_id")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn export_all_raw(&self) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare("SELECT raw FROM ops ORDER BY op_id")?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn known_op_ids(&self) -> Result<HashSet<String>> {
        let mut stmt = self.conn.prepare("SELECT op_id FROM ops")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut set = HashSet::new();
        for row in rows {
            set.insert(row?);
        }
        Ok(set)
    }

    fn ensure_admin(&self) -> Result<()> {
        let role: Option<String> = self
            .conn
            .query_row(
                "SELECT role FROM members WHERE key_id = ?1 AND active = 1",
                params![self.identity.key_id],
                |row| row.get(0),
            )
            .optional()?;
        match role.as_deref() {
            Some("admin") => Ok(()),
            _ => Err(Error::PermissionDenied("admin role required".into())),
        }
    }

    pub fn ensure_can_write(&self, item: &str) -> Result<()> {
        let role: Option<String> = self
            .conn
            .query_row(
                "SELECT role FROM members WHERE key_id = ?1 AND active = 1",
                params![self.identity.key_id],
                |row| row.get(0),
            )
            .optional()?;
        match role.as_deref() {
            Some("ci") => return Err(Error::PermissionDenied("ci members are read-only".into())),
            Some("admin") => return Ok(()),
            Some("member") => {}
            _ => return Err(Error::PermissionDenied("not an active member".into())),
        }
        let policy = self.current_policy()?;
        let Some((_, profile, _)) = split_item(item) else {
            return Ok(());
        };
        if let Some(rule) = policy.rule_for_profile(profile) {
            let member_id = self
                .member_id_for_key(&self.identity.key_id)?
                .ok_or_else(|| Error::PermissionDenied("no member id".into()))?;
            if rule.writers.iter().any(|w| w == &member_id) {
                Ok(())
            } else {
                Err(Error::PermissionDenied(format!(
                    "not a writer for profile {profile}"
                )))
            }
        } else {
            Ok(())
        }
    }

    fn reload_devices_from_registry(&mut self) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare("SELECT key_id, age_recipient, verifying_key FROM device_keys")?;
        let rows = stmt.query_map([], |row| {
            let key_id: String = row.get(0)?;
            let age_recipient: String = row.get(1)?;
            let verifying_key: Vec<u8> = row.get(2)?;
            Ok((key_id, age_recipient, verifying_key))
        })?;
        for row in rows {
            let (key_id, age_recipient, verifying_key) = row?;
            if verifying_key.len() != 32 {
                continue;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&verifying_key);
            self.devices.insert(
                key_id.clone(),
                DevicePublic {
                    key_id,
                    age_recipient,
                    verifying_key: key,
                },
            );
        }
        // Also load current members (covers DBs that predate device_keys fills).
        let mut stmt = self
            .conn
            .prepare("SELECT key_id, age_recipient, verifying_key FROM members")?;
        let rows = stmt.query_map([], |row| {
            let key_id: String = row.get(0)?;
            let age_recipient: String = row.get(1)?;
            let verifying_key: Vec<u8> = row.get(2)?;
            Ok((key_id, age_recipient, verifying_key))
        })?;
        for row in rows {
            let (key_id, age_recipient, verifying_key) = row?;
            if verifying_key.len() != 32 {
                continue;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&verifying_key);
            self.devices.insert(
                key_id.clone(),
                DevicePublic {
                    key_id,
                    age_recipient,
                    verifying_key: key,
                },
            );
        }
        Ok(())
    }

    pub fn member_id_for_key(&self, key_id: &str) -> Result<Option<String>> {
        let ids = self.member_ids_for_key(key_id)?;
        Ok(ids.into_iter().next())
    }

    pub fn member_is_active(&self, member_id: &str) -> Result<bool> {
        let active: Option<i64> = self
            .conn
            .query_row(
                "SELECT active FROM members WHERE member_id = ?1",
                params![member_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(active == Some(1))
    }

    pub fn has_device_key(&self, key_id: &str) -> Result<bool> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT key_id FROM device_keys WHERE key_id = ?1",
                params![key_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }
}

fn configure_connection(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         PRAGMA secure_delete=ON;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=FULL;
         PRAGMA trusted_schema=OFF;",
    )?;
    Ok(())
}

/// Create missing parent directories with mode `0700`. Never chmod a directory
/// that already existed (Codex P2 — e.g. do not tighten `/tmp`).
fn ensure_private_parents(db_path: &Path) -> Result<()> {
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    let mut missing = Vec::new();
    let mut cursor = parent.to_path_buf();
    loop {
        if cursor.exists() {
            break;
        }
        missing.push(cursor.clone());
        match cursor.parent() {
            Some(p) if p != cursor.as_path() => cursor = p.to_path_buf(),
            _ => break,
        }
    }
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in missing.into_iter().rev() {
            if dir.exists() {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    Ok(())
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)?;
        if meta.permissions().mode() & 0o7777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::generate_device;
    use tempfile::tempdir;

    fn sync_from(src: &Replica, dst: &mut Replica) {
        for raw in src.export_all_raw().unwrap() {
            let _ = dst.import_bytes(&raw);
        }
    }

    #[test]
    fn put_get_round_trip_and_permissions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("replica.db");
        let id = generate_device();
        let mut r = Replica::init(&path, "plektra", id).unwrap();
        r.put("demo/dev/KEY", b"value-1").unwrap();
        match r.get("demo/dev/KEY").unwrap() {
            ItemState::Value { value, .. } => assert_eq!(value, b"value-1"),
            other => panic!("unexpected {other:?}"),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn concurrent_puts_surface_conflict_not_lww() {
        let dir = tempdir().unwrap();
        let a_id = generate_device();
        let b_id = generate_device();
        let a_path = dir.path().join("a.db");
        let b_path = dir.path().join("b.db");
        let mut a = Replica::init(&a_path, "plektra", a_id).unwrap();
        let b_pub = b_id.public();
        let b_member = format!("member:{}", &b_pub.key_id[..16]);
        a.add_member(&b_member, MemberRole::Member, &b_pub).unwrap();
        std::fs::copy(&a_path, &b_path).unwrap();
        let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();

        let item = "demo/dev/KEY";
        a.put(item, b"base").unwrap();
        sync_from(&a, &mut b);
        assert!(matches!(b.get(item).unwrap(), ItemState::Value { .. }));

        let op_a = a.put(item, b"from-a").unwrap();
        let op_b = b.put(item, b"from-b").unwrap();
        assert_ne!(op_a.outer.op_id, op_b.outer.op_id);

        b.import_bytes(&op_a.raw).unwrap();
        a.import_bytes(&op_b.raw).unwrap();

        for replica in [&a, &b] {
            match replica.get(item).unwrap() {
                ItemState::Conflict { heads } => {
                    assert_eq!(heads.len(), 2);
                    let values: Vec<_> = heads.iter().filter_map(|h| h.value.clone()).collect();
                    assert!(values.contains(&b"from-a".to_vec()));
                    assert!(values.contains(&b"from-b".to_vec()));
                }
                other => panic!("expected conflict, got {other:?}"),
            }
        }

        let resolved = a.resolve_keep(item, &op_b.outer.op_id).unwrap();
        assert!(matches!(
            a.get(item).unwrap(),
            ItemState::Value { value, .. } if value == b"from-b"
        ));
        b.import_bytes(&resolved.raw).unwrap();
        assert!(matches!(
            b.get(item).unwrap(),
            ItemState::Value { value, .. } if value == b"from-b"
        ));
    }

    #[test]
    fn delete_concurrent_with_put_is_conflict() {
        let dir = tempdir().unwrap();
        let a_id = generate_device();
        let b_id = generate_device();
        let a_path = dir.path().join("a.db");
        let b_path = dir.path().join("b.db");
        let mut a = Replica::init(&a_path, "plektra", a_id).unwrap();
        let b_pub = b_id.public();
        a.add_member(
            &format!("member:{}", &b_pub.key_id[..16]),
            MemberRole::Member,
            &b_pub,
        )
        .unwrap();
        std::fs::copy(&a_path, &b_path).unwrap();
        let mut b = Replica::open(&b_path, b_id, [a.identity().public(), b_pub]).unwrap();
        let item = "demo/dev/KEY";
        a.put(item, b"base").unwrap();
        sync_from(&a, &mut b);
        let del = a.delete(item).unwrap().unwrap();
        let put = b.put(item, b"still").unwrap();
        b.import_bytes(&del.raw).unwrap();
        a.import_bytes(&put.raw).unwrap();
        assert!(matches!(a.get(item).unwrap(), ItemState::Conflict { .. }));
    }

    #[test]
    fn device_key_retained_after_remove() {
        let dir = tempdir().unwrap();
        let a_id = generate_device();
        let b_id = generate_device();
        let path = dir.path().join("replica.db");
        let mut a = Replica::init(&path, "plektra", a_id).unwrap();
        let b_pub = b_id.public();
        let b_member = format!("member:{}", &b_pub.key_id[..16]);
        a.add_member(&b_member, MemberRole::Member, &b_pub).unwrap();
        assert!(a.has_device_key(&b_pub.key_id).unwrap());
        a.remove_member(&b_member).unwrap();
        assert!(a.has_device_key(&b_pub.key_id).unwrap());
    }
}
