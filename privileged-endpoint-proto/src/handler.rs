//! The endpoint itself: three methods, and a set of refusals.

use crate::broker;
use async_trait::async_trait;
use secretspec_ipc::error::{ErrorKind, RpcError};
use secretspec_ipc::protocol::provider::{
    self as wire, Address, CoordinateName, Coordinates, InitializeApplication, Metadata,
    Persistence, ResolveAddressResult,
};
use secretspec_ipc::provider::{ProvidedSecret, ProviderHandler};
use secretspec_ipc::server::{RequestContext, RpcResult};
use std::path::PathBuf;
use std::sync::OnceLock;

// Native addresses name a declared item without optional coordinates.
const SUPPORTED_COORDINATES: &[CoordinateName] = &[];

/// Where a `provider.get` actually goes.
pub enum Backend {
    /// No privileged access whatsoever. Serves the upstream conformance cases,
    /// which address a fictional in-memory store and only need the session
    /// lifecycle to behave.
    #[cfg(any(test, feature = "conformance"))]
    Conformance,
    /// Every read crosses the installed `sudo` boundary via the unprivileged
    /// client at this path.
    Client { path: PathBuf, pool: String },
}

pub struct PrivilegedEndpoint {
    backend: Backend,
    /// The audit reason for this session, captured once at `initialize`.
    ///
    /// Upstream gives every provider session exactly one reason and isolates
    /// sessions by it (`provider-session-isolation.json`), which lines up with
    /// this fork's rule that no privileged read happens without one.
    reason: OnceLock<String>,
}

impl PrivilegedEndpoint {
    pub fn new(backend: Backend) -> Self {
        Self {
            backend,
            reason: OnceLock::new(),
        }
    }

    /// The declared name a caller's address refers to.
    ///
    /// The privileged vault is a single system-scoped namespace with a
    /// root-owned manifest. The caller's project and profile are independent
    /// of that manifest and only the declared key crosses the broker boundary.
    fn declared_name(address: &Address) -> RpcResult<&str> {
        let name = match address {
            Address::Convention { key, .. } => key,
            Address::Native { coordinates } => {
                if coordinates.unsupported(SUPPORTED_COORDINATES).is_some() {
                    return Err(RpcError::new(ErrorKind::InvalidParams));
                }
                &coordinates.item
            }
        };
        if !broker::is_safe_name(name) {
            return Err(RpcError::new(ErrorKind::InvalidParams));
        }
        Ok(name)
    }
}

#[async_trait]
impl ProviderHandler for PrivilegedEndpoint {
    /// Exactly the mediated surface, and nothing more.
    ///
    /// Upstream gates calls by these capabilities before dispatch.
    fn capabilities(&self) -> Vec<String> {
        vec![
            wire::method::RESOLVE_ADDRESS.to_string(),
            wire::method::GET.to_string(),
        ]
    }

    async fn initialize(
        &self,
        _context: &RequestContext,
        application: InitializeApplication,
    ) -> RpcResult<Metadata> {
        // Only the audit reason comes from session context. The executable
        // and pool are fixed by launch arguments, and the installed broker
        // resolves that pool from its protected registry.
        let reason = application
            .context
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|reason| !reason.is_empty() && !reason.contains('\0'))
            .ok_or_else(|| RpcError::new(ErrorKind::InvalidParams))?;
        let identity = match &self.backend {
            #[cfg(any(test, feature = "conformance"))]
            Backend::Conformance => format!("{}://conformance", application.scheme),
            Backend::Client { pool, .. } => format!("{}://{pool}", application.scheme),
        };

        self.reason
            .set(reason.to_string())
            .map_err(|_| RpcError::new(ErrorKind::Conflict))?;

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
        Ok(ResolveAddressResult {
            coordinates: Coordinates {
                item: Self::declared_name(&address)?.to_owned(),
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
        let name = Self::declared_name(&address)?;
        match &self.backend {
            #[cfg(any(test, feature = "conformance"))]
            Backend::Conformance => {
                // The conformance suite drives cancellation and deadline
                // handling through a key that never completes.
                if name == "__BLOCK__" {
                    context.cancellation.cancelled().await;
                    return Err(RpcError::new(ErrorKind::Cancelled));
                }
                Ok(None)
            }
            Backend::Client { path, pool } => {
                let reason = self
                    .reason
                    .get()
                    .ok_or_else(|| RpcError::new(ErrorKind::Internal))?;
                // Dropping the broker future kills the immediate child.
                // The broker may already have begun or audited the read.
                tokio::select! {
                    biased;
                    () = context.cancellation.cancelled() => {
                        Err(RpcError::new(ErrorKind::Cancelled))
                    }
                    result = broker::get(path, pool, name, reason) => result,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn convention(key: &str) -> Address {
        Address::Convention {
            project: "payments".into(),
            profile: "production".into(),
            key: key.into(),
        }
    }

    #[test]
    fn the_advertised_surface_is_read_only_and_legal() {
        let endpoint = PrivilegedEndpoint::new(Backend::Conformance);
        let capabilities = endpoint.capabilities();
        assert!(wire::validate_capabilities(&capabilities).is_ok());
        for write in [
            wire::method::SET,
            wire::method::SET_EXPIRING,
            wire::method::DELETE,
            wire::method::CLEAR,
        ] {
            assert!(
                !capabilities.iter().any(|capability| capability == write),
                "{write} must not be advertised"
            );
        }
    }

    #[test]
    fn native_addresses_require_only_the_declared_item() {
        let native = Coordinates {
            item: "TOKEN".into(),
            field: None,
            vault: None,
            section: None,
            version: None,
        };
        assert_eq!(
            PrivilegedEndpoint::declared_name(&Address::Native {
                coordinates: native.clone(),
            })
            .unwrap(),
            "TOKEN"
        );
        for coordinates in [
            Coordinates {
                field: Some("password".into()),
                ..native.clone()
            },
            Coordinates {
                vault: Some("another-pool".into()),
                ..native.clone()
            },
            Coordinates {
                section: Some("settings".into()),
                ..native.clone()
            },
            Coordinates {
                version: Some("1".into()),
                ..native
            },
        ] {
            let error =
                PrivilegedEndpoint::declared_name(&Address::Native { coordinates }).unwrap_err();
            assert_eq!(error.data.kind, ErrorKind::InvalidParams);
        }
    }

    #[test]
    fn project_and_profile_are_not_part_of_the_address() {
        assert_eq!(
            PrivilegedEndpoint::declared_name(&convention("TOKEN")).unwrap(),
            "TOKEN"
        );
        let other = Address::Convention {
            project: "unrelated".into(),
            profile: "development".into(),
            key: "TOKEN".into(),
        };
        assert_eq!(
            PrivilegedEndpoint::declared_name(&other).unwrap(),
            PrivilegedEndpoint::declared_name(&convention("TOKEN")).unwrap()
        );
    }
}
