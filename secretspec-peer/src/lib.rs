//! Core library for the `peer://` shared-secret store.
//!
//! Spec: `docs/design/peer-provider-v1.md` (draft format 0).
//! Phase 2 adds CLI, IPC endpoint, relays, and packaging in this crate's binary.

pub mod bootstrap;
pub mod causality;
pub mod codec;
pub mod envelope;
pub mod error;
pub mod git_relay;
pub mod identity;
pub mod identity_store;
pub mod paths;
pub mod policy;
pub mod relay;
pub mod replica;
pub mod sync;
pub mod types;

pub use bootstrap::{
    StoreBootstrap, bootstrap_ci_replica, ci_identity_env_present, open_or_bootstrap_ci,
    read_bootstrap, relay_from_env, resolve_provider_store, write_bootstrap,
};
pub use causality::{RevokeRelation, classify_revoke, happened_before};
pub use envelope::{
    compute_op_id, decode_outer_bytes, seal_op, unsigned_preimage, verified_from_outer,
    verify_and_decrypt, verify_outer_only,
};
pub use error::{Error, Result};
pub use identity::{DeviceIdentity, DevicePublic, KeyId, generate_device};
pub use identity_store::{
    CI_IDENTITY_ENV, CI_RELAY_ENV, CI_STORE_ENV, IdentityBundle, JoinDevice, JoinRequest,
    validate_member_id,
};
pub use paths::validate_store_id;
pub use policy::{
    PolicyRule, PolicyView, StorePolicy, encode_recipients_epoch, parse_recipients_epoch,
    split_item,
};
pub use relay::{export_ops_to_dir, list_op_files, op_rel_path, read_op_file, write_op_file};
pub use replica::{ImportDisposition, MemberRecord, Replica};
pub use sync::{RelayUri, SyncReport, maybe_pull_if_stale, pull_into, push_from, sync_both};
pub use types::*;
