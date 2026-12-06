//! `secretspec.provider/1` endpoint for `peer://` (stdio).

use async_trait::async_trait;
use secretspec_ipc::error::{ErrorKind, RpcError};
use secretspec_ipc::protocol::provider::{
    self as wire, Address, ClearParams, CoordinateName, Coordinates, GetManyParams, GetManyResult,
    GetResult, InitializeApplication, Metadata, NamedGetResult, Persistence, ReflectParams,
    ReflectResult, ResolveAddressResult,
};
use secretspec_ipc::provider::{ProvidedSecret, ProviderHandler, SecretValue, serve_provider};
use secretspec_ipc::server::{RequestContext, RpcResult, ServerConfig};
use secretspec_peer::{
    ConflictPolicy, Error as PeerError, ItemState, RelayUri, Replica, maybe_pull_if_stale,
    push_from, revision_for, split_item,
};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

const SUPPORTED_COORDINATES: &[CoordinateName] = &[];

pub struct PeerProvider {
    store_id: String,
    replica: Mutex<Replica>,
    relay: Option<RelayUri>,
    pulled: AtomicBool,
    conflict_policy: ConflictPolicy,
}

impl PeerProvider {
    pub fn new(
        store_id: String,
        replica: Replica,
        relay: Option<RelayUri>,
        conflict_policy: ConflictPolicy,
    ) -> Self {
        Self {
            store_id,
            replica: Mutex::new(replica),
            relay,
            pulled: AtomicBool::new(false),
            conflict_policy,
        }
    }

    fn map_err(err: PeerError) -> RpcError {
        match err {
            PeerError::Conflict { .. } => RpcError::new(ErrorKind::Conflict),
            PeerError::PermissionDenied(_) => RpcError::new(ErrorKind::PermissionDenied),
            PeerError::Message(msg) if msg.contains("locked") || msg.contains("passphrase") => {
                RpcError::new(ErrorKind::InteractionRequired)
            }
            _ => RpcError::new(ErrorKind::Unavailable),
        }
    }

    fn item_from_address(address: &Address) -> RpcResult<String> {
        match address {
            Address::Convention {
                project,
                profile,
                key,
            } => Ok(format!("{project}/{profile}/{key}")),
            Address::Native { coordinates } => {
                if coordinates.unsupported(SUPPORTED_COORDINATES).is_some() {
                    return Err(RpcError::new(ErrorKind::InvalidParams));
                }
                if coordinates.item.is_empty() {
                    return Err(RpcError::new(ErrorKind::InvalidParams));
                }
                Ok(coordinates.item.clone())
            }
        }
    }

    fn ensure_session_pull(&self) -> RpcResult<()> {
        if self.pulled.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let Some(relay) = &self.relay else {
            return Ok(());
        };
        let mut replica = self
            .replica
            .lock()
            .map_err(|_| RpcError::new(ErrorKind::Internal))?;
        replica.set_conflict_policy(self.conflict_policy);
        let _ = maybe_pull_if_stale(&mut replica, relay);
        Ok(())
    }

    fn with_replica_mut<F, T>(&self, f: F) -> RpcResult<T>
    where
        F: FnOnce(&mut Replica) -> Result<T, PeerError>,
    {
        self.ensure_session_pull()?;
        let mut replica = self
            .replica
            .lock()
            .map_err(|_| RpcError::new(ErrorKind::Internal))?;
        replica.set_conflict_policy(self.conflict_policy);
        f(&mut replica).map_err(Self::map_err)
    }

    fn with_replica<F, T>(&self, f: F) -> RpcResult<T>
    where
        F: FnOnce(&Replica) -> Result<T, PeerError>,
    {
        self.ensure_session_pull()?;
        let mut replica = self
            .replica
            .lock()
            .map_err(|_| RpcError::new(ErrorKind::Internal))?;
        replica.set_conflict_policy(self.conflict_policy);
        f(&replica).map_err(Self::map_err)
    }

    fn push_best_effort(&self) {
        let Some(relay) = &self.relay else {
            return;
        };
        if let Ok(replica) = self.replica.lock() {
            let _ = push_from(&replica, relay);
        }
    }
}

#[async_trait]
impl ProviderHandler for PeerProvider {
    fn capabilities(&self) -> Vec<String> {
        vec![
            wire::method::RESOLVE_ADDRESS.to_string(),
            wire::method::GET.to_string(),
            wire::method::GET_MANY.to_string(),
            wire::method::EXISTS.to_string(),
            wire::method::SET.to_string(),
            wire::method::DELETE.to_string(),
            wire::method::CHECK_WRITABLE.to_string(),
            wire::method::CHECK_DELETABLE.to_string(),
            wire::method::DESCRIBE_WRITE_TARGET.to_string(),
            wire::method::CLEAR.to_string(),
            wire::method::REFLECT.to_string(),
        ]
    }

    async fn initialize(
        &self,
        _context: &RequestContext,
        application: InitializeApplication,
    ) -> RpcResult<Metadata> {
        if application.scheme != "peer" {
            return Err(RpcError::new(ErrorKind::InvalidParams));
        }
        let rest = application
            .uri
            .strip_prefix("peer://")
            .ok_or_else(|| RpcError::new(ErrorKind::InvalidParams))?;
        let store = rest.split('?').next().unwrap_or(rest);
        if !store.is_empty() {
            secretspec_peer::validate_store_id(store)
                .map_err(|_| RpcError::new(ErrorKind::InvalidParams))?;
            if store != self.store_id {
                return Err(RpcError::new(ErrorKind::InvalidRequest));
            }
        }
        let identity = format!("peer://{}", self.store_id);
        Ok(Metadata {
            name: application.scheme,
            display_uri: identity.clone(),
            supported_coordinates: SUPPORTED_COORDINATES.to_vec(),
            generated_value_persistence: Persistence::Persist,
            prompted_value_persistence: Persistence::Persist,
            storage_identity: identity.clone(),
            entry_container_identity: identity,
            physical_store_path: None,
        })
    }

    async fn resolve_address(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<ResolveAddressResult> {
        let item = Self::item_from_address(&address)?;
        Ok(ResolveAddressResult {
            coordinates: Coordinates {
                item,
                field: None,
                vault: None,
                section: None,
                version: None,
            },
        })
    }

    async fn get(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<Option<ProvidedSecret>> {
        let item = Self::item_from_address(&address)?;
        self.with_replica(|replica| match replica.get(&item)? {
            ItemState::Value { value, op_id, .. } => {
                let text = String::from_utf8(value)
                    .map_err(|_| PeerError::msg("secret value is not utf-8"))?;
                let revision = secretspec_ipc::Revision::new(revision_for(&op_id))
                    .map_err(|_| PeerError::msg("bad revision"))?;
                Ok(Some(
                    ProvidedSecret::new(text, None).with_revision(Some(revision)),
                ))
            }
            ItemState::Missing | ItemState::Tombstone { .. } => Ok(None),
            ItemState::Conflict { heads } => Err(PeerError::Conflict {
                item: item.clone(),
                heads: heads.len(),
            }),
        })
    }

    async fn get_many(
        &self,
        context: RequestContext,
        params: GetManyParams,
    ) -> RpcResult<GetManyResult> {
        let mut results = Vec::with_capacity(params.requests.len());
        for request in params.requests {
            let name = request.name.clone();
            let value = self.get(context.clone(), request.address).await?;
            let outcome = match value {
                Some(secret) => {
                    let revision = secret
                        .revision()
                        .and_then(|r| secretspec_ipc::Revision::new(r.as_str().to_string()).ok());
                    GetResult::Found {
                        value: secret.value().to_string(),
                        expires_at_unix_ms: secret.expires_at_unix_ms(),
                        revision,
                    }
                }
                None => GetResult::Missing,
            };
            results.push(NamedGetResult { name, outcome });
        }
        Ok(GetManyResult { results })
    }

    async fn exists(&self, _context: RequestContext, address: Address) -> RpcResult<bool> {
        let item = Self::item_from_address(&address)?;
        self.with_replica(|replica| match replica.get(&item)? {
            ItemState::Value { .. } => Ok(true),
            ItemState::Conflict { heads } => Err(PeerError::Conflict {
                item,
                heads: heads.len(),
            }),
            ItemState::Missing | ItemState::Tombstone { .. } => Ok(false),
        })
    }

    async fn set(
        &self,
        _context: RequestContext,
        address: Address,
        value: SecretValue,
    ) -> RpcResult<()> {
        let item = Self::item_from_address(&address)?;
        self.with_replica_mut(|replica| {
            replica.put(&item, value.expose().as_bytes())?;
            Ok(())
        })?;
        self.push_best_effort();
        Ok(())
    }

    async fn delete(&self, _context: RequestContext, address: Address) -> RpcResult<bool> {
        let item = Self::item_from_address(&address)?;
        let deleted = self.with_replica_mut(|replica| Ok(replica.delete(&item)?.is_some()))?;
        if deleted {
            self.push_best_effort();
        }
        Ok(deleted)
    }

    async fn check_writable(&self, _context: RequestContext, address: Address) -> RpcResult<()> {
        let item = Self::item_from_address(&address)?;
        self.with_replica(|replica| replica.ensure_can_write(&item))
    }

    async fn check_deletable(&self, context: RequestContext, address: Address) -> RpcResult<()> {
        self.check_writable(context, address).await
    }

    async fn describe_write_target(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<String> {
        let item = Self::item_from_address(&address)?;
        let (project, profile, key) = split_item(&item).unwrap_or(("?", "?", item.as_str()));
        Ok(format!(
            "peer store '{}' project '{}' profile '{}' key '{}'",
            self.store_id, project, profile, key
        ))
    }

    async fn clear(&self, _context: RequestContext, _params: ClearParams) -> RpcResult<usize> {
        Err(RpcError::new(ErrorKind::PermissionDenied))
    }

    async fn reflect(
        &self,
        _context: RequestContext,
        _params: ReflectParams,
    ) -> RpcResult<ReflectResult> {
        Ok(ReflectResult {
            schema_version: 1,
            declarations: BTreeMap::new(),
        })
    }
}

pub struct ConformanceProvider;

impl ConformanceProvider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ProviderHandler for ConformanceProvider {
    fn capabilities(&self) -> Vec<String> {
        vec![
            wire::method::RESOLVE_ADDRESS.to_string(),
            wire::method::GET.to_string(),
            wire::method::GET_MANY.to_string(),
            wire::method::EXISTS.to_string(),
            wire::method::SET.to_string(),
            wire::method::DELETE.to_string(),
            wire::method::CHECK_WRITABLE.to_string(),
            wire::method::CHECK_DELETABLE.to_string(),
            wire::method::DESCRIBE_WRITE_TARGET.to_string(),
            wire::method::CLEAR.to_string(),
            wire::method::REFLECT.to_string(),
            wire::method::SET_EXPIRING.to_string(),
        ]
    }

    async fn initialize(
        &self,
        _context: &RequestContext,
        application: InitializeApplication,
    ) -> RpcResult<Metadata> {
        let identity = format!("{}://conformance", application.scheme);
        Ok(Metadata {
            name: application.scheme,
            display_uri: identity.clone(),
            supported_coordinates: SUPPORTED_COORDINATES.to_vec(),
            generated_value_persistence: Persistence::Persist,
            prompted_value_persistence: Persistence::Persist,
            storage_identity: identity.clone(),
            entry_container_identity: identity,
            physical_store_path: None,
        })
    }

    async fn resolve_address(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<ResolveAddressResult> {
        let item = PeerProvider::item_from_address(&address)?;
        Ok(ResolveAddressResult {
            coordinates: Coordinates {
                item,
                field: None,
                vault: None,
                section: None,
                version: None,
            },
        })
    }

    async fn get(
        &self,
        context: RequestContext,
        address: Address,
    ) -> RpcResult<Option<ProvidedSecret>> {
        let item = PeerProvider::item_from_address(&address)?;
        if item == "__BLOCK__" {
            context.cancellation.cancelled().await;
            return Err(RpcError::new(ErrorKind::Cancelled));
        }
        Ok(None)
    }

    async fn exists(&self, _context: RequestContext, _address: Address) -> RpcResult<bool> {
        Ok(false)
    }

    async fn set(
        &self,
        _context: RequestContext,
        _address: Address,
        _value: SecretValue,
    ) -> RpcResult<()> {
        Ok(())
    }

    async fn delete(&self, _context: RequestContext, _address: Address) -> RpcResult<bool> {
        Ok(false)
    }

    async fn check_writable(&self, _context: RequestContext, _address: Address) -> RpcResult<()> {
        Ok(())
    }

    async fn check_deletable(&self, _context: RequestContext, _address: Address) -> RpcResult<()> {
        Ok(())
    }

    async fn describe_write_target(
        &self,
        _context: RequestContext,
        _address: Address,
    ) -> RpcResult<String> {
        Ok("peer conformance".into())
    }

    async fn clear(&self, _context: RequestContext, _params: ClearParams) -> RpcResult<usize> {
        Ok(0)
    }

    async fn reflect(
        &self,
        _context: RequestContext,
        _params: ReflectParams,
    ) -> RpcResult<ReflectResult> {
        Ok(ReflectResult {
            schema_version: 1,
            declarations: BTreeMap::new(),
        })
    }
}

pub async fn run_provider(store_id: &str) -> Result<(), i32> {
    secretspec_peer::validate_store_id(store_id).map_err(|_| 1)?;
    let (identity, _bundle) =
        secretspec_peer::identity_store::resolve_identity(store_id).map_err(|_| 1)?;
    let (mut replica, relay) =
        secretspec_peer::bootstrap::open_or_bootstrap_ci(store_id, identity).map_err(|_| 1)?;
    let mut policy = ConflictPolicy::Fail;
    if let Ok(Some(raw)) = replica.get_meta("on_conflict") {
        if let Some(p) = ConflictPolicy::parse(&raw) {
            policy = p;
            replica.set_conflict_policy(p);
        }
    }
    let endpoint = PeerProvider::new(store_id.to_string(), replica, relay, policy);
    if serve_provider(
        tokio::io::stdin(),
        tokio::io::stdout(),
        endpoint,
        ServerConfig::default(),
    )
    .await
    .is_err()
    {
        return Err(1);
    }
    Ok(())
}

pub async fn run_conformance() -> Result<(), i32> {
    if serve_provider(
        tokio::io::stdin(),
        tokio::io::stdout(),
        ConformanceProvider::new(),
        ServerConfig::default(),
    )
    .await
    .is_err()
    {
        return Err(1);
    }
    Ok(())
}

pub fn resolve_provider_store_with_override(cli_store: Option<&str>) -> Result<String, String> {
    if let Some(store) = cli_store {
        secretspec_peer::validate_store_id(store).map_err(|e| format!("invalid --store: {e}"))?;
        return Ok(store.to_string());
    }
    if let Ok(store) = std::env::var(secretspec_peer::CI_STORE_ENV) {
        if !store.is_empty() {
            secretspec_peer::validate_store_id(&store)
                .map_err(|e| format!("invalid {}: {e}", secretspec_peer::CI_STORE_ENV))?;
            return Ok(store);
        }
    }
    // CI identity bundles minted after this fix carry store_id.
    if let Ok(env) = std::env::var(secretspec_peer::CI_IDENTITY_ENV) {
        if !env.trim().is_empty() {
            if let Ok(bundle) = secretspec_peer::IdentityBundle::decode_env(&env) {
                if let Some(store) = bundle.store_id.filter(|s| !s.is_empty()) {
                    secretspec_peer::validate_store_id(&store).map_err(|e| {
                        format!(
                            "invalid store_id in {}: {e}",
                            secretspec_peer::CI_IDENTITY_ENV
                        )
                    })?;
                    return Ok(store);
                }
            }
        }
    }
    let home = secretspec_peer::paths::data_home().map_err(|e| e.to_string())?;
    let mut stores = Vec::new();
    if home.exists() {
        for entry in std::fs::read_dir(&home).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.path().join("replica.db").exists() {
                if let Some(name) = entry.file_name().to_str() {
                    if secretspec_peer::validate_store_id(name).is_ok() {
                        stores.push(name.to_string());
                    }
                }
            }
        }
    }
    match stores.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(format!(
            "no local peer store; set {} or run secretspec-peer ci-bootstrap / init",
            secretspec_peer::CI_STORE_ENV
        )),
        _ => Err(format!(
            "multiple peer stores; set {} or use a per-store claim",
            secretspec_peer::CI_STORE_ENV
        )),
    }
}

#[allow(dead_code)]
pub fn resolve_provider_store() -> Result<String, String> {
    resolve_provider_store_with_override(None)
}
