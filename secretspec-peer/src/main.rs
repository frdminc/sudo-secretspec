//! secretspec-peer CLI and `provider` endpoint.

mod provider_endpoint;

use clap::{Parser, Subcommand};
use secretspec_peer::identity_store::{
    IdentityBundle, JoinDevice, JoinRequest, create_and_save_identity, resolve_identity,
    save_identity, validate_member_id,
};
use secretspec_peer::paths::{
    claim_path, ensure_dir_private, identity_path, replica_db_path, store_dir, user_providers_d,
};
use secretspec_peer::policy::PolicyRule;
use secretspec_peer::sync::{RelayUri, sync_both};
use secretspec_peer::{MemberRole, Replica, generate_device, list_op_files};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "secretspec-peer",
    about = "Shared peer:// secret store (CLI + secretspec.provider/1 endpoint)",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Write the user providers.d claim (explicit; packages never do this silently).
    Setup {
        /// Absolute path to the secretspec-peer executable.
        #[arg(long)]
        executable: Option<PathBuf>,
    },
    /// Create a store, local replica, first admin identity, and default relay.
    Init {
        store: String,
        #[arg(long)]
        relay: String,
        #[arg(long, default_value = "fail")]
        on_conflict: String,
    },
    /// Create a device identity and publish a join request on the relay.
    Join {
        store: String,
        #[arg(long)]
        relay: String,
        #[arg(long = "as")]
        as_label: Option<String>,
    },
    /// Admin: accept a join request (member id or path to request JSON).
    Approve {
        store: String,
        member: String,
        #[arg(long, default_value = "member")]
        role: String,
        /// Allow rebinding an existing active member to a different device key.
        #[arg(long)]
        force_rebind: bool,
    },
    /// List members, devices, and roles.
    Members { store: String },
    /// Show or set literal reader/writer member ids for a profile (named groups are not implemented in format 0).
    Policy {
        store: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, value_delimiter = ',')]
        readers: Option<Vec<String>>,
        #[arg(long, value_delimiter = ',')]
        writers: Option<Vec<String>>,
    },
    /// Pull + push now.
    Sync { store: String },
    /// Freshness, unpushed ops, conflicts, quarantine.
    Status { store: String },
    /// List conflicts.
    Conflicts { store: String },
    /// Resolve a conflict by keeping one head op id.
    Resolve {
        /// Item address `project/profile/key`.
        item: String,
        #[arg(long)]
        keep: String,
        #[arg(long)]
        store: Option<String>,
    },
    /// Who changed which item when (metadata only).
    Log { store: String },
    /// Remove a member and print rotation debt.
    Revoke { store: String, member: String },
    /// Mint a read-only CI identity bundle for given profiles.
    CiIdentity {
        store: String,
        name: String,
        #[arg(long = "profile", required = true)]
        profiles: Vec<String>,
    },
    /// Bootstrap a local replica for a pre-minted CI identity (fresh runner) (`0.21.1-sudo.14+`).
    CiBootstrap {
        store: String,
        #[arg(long)]
        relay: String,
    },
    /// Stdio Secret Provider Protocol endpoint (not for humans).
    Provider {
        #[arg(long, hide = true)]
        conformance: bool,
        #[arg(long)]
        store: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

fn run(cli: Cli) -> Result<(), ExitCode> {
    match cli.command {
        Commands::Setup { executable } => cmd_setup(executable),
        Commands::Init {
            store,
            relay,
            on_conflict,
        } => cmd_init(&store, &relay, &on_conflict),
        Commands::Join {
            store,
            relay,
            as_label,
        } => cmd_join(&store, &relay, as_label.as_deref()),
        Commands::Approve {
            store,
            member,
            role,
            force_rebind,
        } => cmd_approve(&store, &member, &role, force_rebind),
        Commands::Members { store } => cmd_members(&store),
        Commands::Policy {
            store,
            profile,
            readers,
            writers,
        } => cmd_policy(&store, profile.as_deref(), readers, writers),
        Commands::Sync { store } => cmd_sync(&store),
        Commands::Status { store } => cmd_status(&store),
        Commands::Conflicts { store } => cmd_conflicts(&store),
        Commands::Resolve { item, keep, store } => cmd_resolve(store.as_deref(), &item, &keep),
        Commands::Log { store } => cmd_log(&store),
        Commands::Revoke { store, member } => cmd_revoke(&store, &member),
        Commands::CiIdentity {
            store,
            name,
            profiles,
        } => cmd_ci_identity(&store, &name, &profiles),
        Commands::CiBootstrap { store, relay } => cmd_ci_bootstrap(&store, &relay),
        Commands::Provider { conformance, store } => {
            let rt = tokio::runtime::Runtime::new().map_err(|_| ExitCode::from(1))?;
            let result = if conformance {
                rt.block_on(provider_endpoint::run_conformance())
            } else {
                let store = match store {
                    Some(s) => {
                        validate_store_id(&s)?;
                        s
                    }
                    None => provider_endpoint::resolve_provider_store().map_err(|e| {
                        eprintln!("error: {e}");
                        ExitCode::from(1)
                    })?,
                };
                rt.block_on(provider_endpoint::run_provider(&store))
            };
            result.map_err(|code| ExitCode::from(code as u8))
        }
    }
}

fn fail(msg: impl std::fmt::Display) -> Result<(), ExitCode> {
    eprintln!("error: {msg}");
    Err(ExitCode::from(1))
}

fn open_store(store: &str) -> Result<(Replica, Option<RelayUri>), ExitCode> {
    let (identity, _) = resolve_identity(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    secretspec_peer::bootstrap::open_or_bootstrap_ci(store, identity).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })
}

fn cmd_setup(executable: Option<PathBuf>) -> Result<(), ExitCode> {
    let exe = match executable {
        Some(p) => p,
        None => std::env::current_exe().map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?,
    };
    if !exe.is_absolute() {
        return fail("executable must be an absolute path");
    }
    let dir = user_providers_d().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    ensure_dir_private(&dir).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let claim = claim_path().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let body = serde_json::json!({
        "executable": exe,
        // RELAY must be listed so the provider child inherits the workflow's
        // SECRETSPEC_PEER_RELAY (external providers drop undeclared parent env).
        "environment": [
            "SECRETSPEC_PEER_IDENTITY",
            "SECRETSPEC_PEER_STORE",
            "SECRETSPEC_PEER_RELAY"
        ]
    });
    let bytes = serde_json::to_vec_pretty(&body).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    std::fs::write(&claim, bytes).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    println!("wrote {}", claim.display());
    println!("Homebrew and packages do not write this claim; setup is explicit.");
    Ok(())
}

fn cmd_init(store: &str, relay: &str, on_conflict: &str) -> Result<(), ExitCode> {
    validate_store_id(store)?;
    let relay_uri = RelayUri::parse(relay).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if secretspec_peer::ConflictPolicy::parse(on_conflict).is_none() {
        return fail("on_conflict must be fail or newest");
    }
    let dir = store_dir(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let id_path = identity_path(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let db = replica_db_path(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    // Refuse before generating a new identity so a retry cannot clobber keys.
    if db.exists() {
        return fail(format!("replica already exists at {}", db.display()));
    }
    if id_path.exists() {
        return fail(format!(
            "identity already exists at {}; refuse to overwrite",
            id_path.display()
        ));
    }
    ensure_dir_private(&dir).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let member_id = format!("admin:{}", store);
    let (identity, _) = create_and_save_identity(store, &member_id, "admin").map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    // Fix member id to include key prefix after generation.
    let member_id = format!("member:{}", &identity.key_id[..16]);
    let bundle = IdentityBundle::from_identity(&identity, Some(&member_id), Some("admin"));
    save_identity(&id_path, &bundle).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let mut replica = Replica::init(&db, store, identity.clone()).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    replica
        .set_meta("relay", &relay_uri.as_string())
        .map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
    replica.set_meta("on_conflict", on_conflict).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if let RelayUri::Dir(path) = &relay_uri {
        std::fs::create_dir_all(path).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
    }
    let bootstrap =
        secretspec_peer::bootstrap::StoreBootstrap::from_admin(store, &identity.public());
    secretspec_peer::bootstrap::write_bootstrap(&relay_uri, &bootstrap).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let report = sync_both(&mut replica, &relay_uri).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    println!(
        "initialized store '{store}' relay={} pushed={}",
        relay_uri.as_string(),
        report.pushed
    );
    println!("run: secretspec-peer setup --executable $(command -v secretspec-peer)");
    Ok(())
}

fn cmd_join(store: &str, relay: &str, as_label: Option<&str>) -> Result<(), ExitCode> {
    validate_store_id(store)?;
    let relay_uri = RelayUri::parse(relay).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let id_path = identity_path(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let db = replica_db_path(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if id_path.exists() || db.exists() {
        return fail(format!(
            "store '{store}' already has local identity/replica; refuse to overwrite"
        ));
    }
    let identity = generate_device();
    let member_id = as_label
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("member:{}", &identity.key_id[..16]));
    validate_member_id(&member_id).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let bundle = IdentityBundle::from_identity(&identity, Some(&member_id), Some("member"));
    let dir = store_dir(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    ensure_dir_private(&dir).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    save_identity(&id_path, &bundle).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    {
        let bootstrap =
            secretspec_peer::bootstrap::read_bootstrap(&relay_uri, store).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
        let genesis = bootstrap.genesis_public().map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
        let mut replica = Replica::bootstrap_empty(&db, store, identity.clone()).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
        replica.register_device(genesis).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
        replica
            .set_meta("relay", &relay_uri.as_string())
            .map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
        let _ = secretspec_peer::pull_into(&mut replica, &relay_uri);
    }
    let request = JoinRequest::signed(
        &identity,
        JoinRequest {
            format: 0,
            store_id: store.to_string(),
            member_id: member_id.clone(),
            as_label: as_label.map(str::to_string),
            device: JoinDevice::from_public(&identity.public()),
            signature_hex: String::new(),
        },
    )
    .map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let bytes = serde_json::to_vec_pretty(&request).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    match &relay_uri {
        RelayUri::Dir(root) => {
            let joins = root.join("joins");
            std::fs::create_dir_all(&joins).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            let path = joins.join(format!("{member_id}.json"));
            std::fs::write(&path, &bytes).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            println!("wrote join request {}", path.display());
        }
        RelayUri::Git(remote) => {
            let work = secretspec_peer::git_relay::default_worktree(store).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            secretspec_peer::git_relay::prepare_worktree(remote, &work).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            let joins = work.join("joins");
            std::fs::create_dir_all(&joins).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            let path = joins.join(format!("{member_id}.json"));
            std::fs::write(&path, &bytes).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            secretspec_peer::git_relay::commit_and_push(
                &work,
                &["joins"],
                "secretspec-peer: join request",
            )
            .map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            println!("published join request for {member_id} via git relay");
        }
    }
    println!("waiting for admin: secretspec-peer approve {store} {member_id}");
    Ok(())
}

fn cmd_approve(store: &str, member: &str, role: &str, force_rebind: bool) -> Result<(), ExitCode> {
    let role = MemberRole::parse(role).ok_or_else(|| {
        eprintln!("error: role must be admin|member|ci");
        ExitCode::from(1)
    })?;
    let (mut replica, relay) = open_store(store)?;
    if let Some(relay) = &relay {
        let _ = secretspec_peer::pull_into(&mut replica, relay);
    }
    let request = load_join_request(store, member, relay.as_ref())?;
    request.verify_signature().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    // Never enroll a member_id that does not match the CLI argument (when the
    // argument is a member id rather than a filesystem path).
    let member_is_path = PathBuf::from(member).exists();
    if !member_is_path && request.member_id != member {
        return fail(format!(
            "join request member_id '{}' does not match approve argument '{}'",
            request.member_id, member
        ));
    }
    if member_is_path {
        validate_member_id(&request.member_id).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
    }
    let device = request.device.to_public().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if let Some(existing) = replica
        .existing_member_device(&request.member_id)
        .map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?
    {
        if existing != device.key_id && !force_rebind {
            return fail(format!(
                "member '{}' is already active with a different device; pass --force-rebind to confirm",
                request.member_id
            ));
        }
    }
    replica
        .add_member(&request.member_id, role, &device)
        .map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
    if let Some(relay) = &relay {
        let report = secretspec_peer::push_from(&replica, relay).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
        if let Some(e) = report.push_error {
            eprintln!("push warning: {e}");
        }
    }
    println!("approved {}", request.member_id);
    Ok(())
}

fn load_join_request(
    store: &str,
    member: &str,
    relay: Option<&RelayUri>,
) -> Result<JoinRequest, ExitCode> {
    let path = PathBuf::from(member);
    if path.exists() {
        let bytes = std::fs::read(&path).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
        return serde_json::from_slice(&bytes).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        });
    }
    let candidates = match relay {
        Some(RelayUri::Dir(root)) => vec![root.join("joins").join(format!("{member}.json"))],
        Some(RelayUri::Git(_)) => {
            let work = secretspec_peer::git_relay::default_worktree(store).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            vec![work.join("joins").join(format!("{member}.json"))]
        }
        None => Vec::new(),
    };
    for path in candidates {
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            return serde_json::from_slice(&bytes).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            });
        }
    }
    eprintln!("error: join request for {member} not found");
    Err(ExitCode::from(1))
}

fn cmd_members(store: &str) -> Result<(), ExitCode> {
    let (replica, _) = open_store(store)?;
    for m in replica.list_members().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })? {
        println!(
            "{}\t{}\t{}\t{}",
            m.member_id,
            m.role.as_str(),
            if m.active { "active" } else { "inactive" },
            &m.key_id[..16]
        );
    }
    Ok(())
}

fn print_policy_rule_warnings(profile: &str, issues: &secretspec_peer::policy::PolicyRuleIssues) {
    let profile_display = secretspec_peer::policy::format_policy_entry(profile);
    if issues.has_unknown() {
        let listed = issues
            .unknown
            .iter()
            .map(|e| secretspec_peer::policy::format_policy_entry(e))
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!(
            "warning: policy profile '{profile_display}' references unknown member id(s): {listed} \
             (named groups are not implemented in draft format 0; entries match member ids literally)"
        );
    }
    if !issues.inactive.is_empty() {
        let listed = issues
            .inactive
            .iter()
            .map(|e| secretspec_peer::policy::format_policy_entry(e))
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!(
            "warning: policy profile '{profile_display}' references inactive (revoked) member id(s): {listed} \
             (inactive members receive no keys and cannot write)"
        );
    }
}

fn cmd_policy(
    store: &str,
    profile: Option<&str>,
    readers: Option<Vec<String>>,
    writers: Option<Vec<String>>,
) -> Result<(), ExitCode> {
    let (mut replica, relay) = open_store(store)?;
    match (profile, readers, writers) {
        (Some(profile), Some(readers), Some(writers)) => {
            let mut policy = replica.current_policy().map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            let rule = PolicyRule {
                profile: profile.to_string(),
                readers,
                writers,
            };
            let issues = replica.validate_policy_rule(&rule).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            policy.upsert_rule(rule);
            replica.set_policy(&policy).map_err(|e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            })?;
            if let Some(relay) = &relay {
                let _ = secretspec_peer::push_from(&replica, relay);
            }
            println!(
                "updated policy for profile {}",
                secretspec_peer::policy::format_policy_entry(profile)
            );
            if !issues.inactive.is_empty() {
                print_policy_rule_warnings(profile, &issues);
            }
            match replica.items_missing_recipients(Some(profile)) {
                Ok(lagging) if !lagging.is_empty() => {
                    println!(
                        "note: policy changes do not re-seal existing items; re-set these item(s) so all current recipients can decrypt:"
                    );
                    for (item, missing) in lagging {
                        println!("  {item} (missing {} recipient key(s))", missing.len());
                    }
                }
                Ok(_) => {
                    println!(
                        "note: policy changes do not re-seal existing items; re-set existing items if recipients changed."
                    );
                }
                Err(e) => {
                    eprintln!("warning: could not check recipient lag: {e}");
                }
            }
        }
        (None, None, None) => match replica.current_policy_view() {
            Ok(secretspec_peer::PolicyView::Conflict) => {
                return fail(
                    "policy conflict: concurrent policy_set heads; resolve before updating",
                );
            }
            Ok(secretspec_peer::PolicyView::Default) => {
                println!("(no policy; all active members are readers/writers)");
            }
            Ok(secretspec_peer::PolicyView::Rules(policy)) => {
                if policy.rules.is_empty() {
                    println!("(no policy; all active members are readers/writers)");
                }
                for rule in &policy.rules {
                    let readers = rule
                        .readers
                        .iter()
                        .map(|e| secretspec_peer::policy::format_policy_entry(e))
                        .collect::<Vec<_>>()
                        .join(",");
                    let writers = rule
                        .writers
                        .iter()
                        .map(|e| secretspec_peer::policy::format_policy_entry(e))
                        .collect::<Vec<_>>()
                        .join(",");
                    println!(
                        "profile={} readers={} writers={}",
                        secretspec_peer::policy::format_policy_entry(&rule.profile),
                        readers,
                        writers
                    );
                    if let Ok(issues) = replica.validate_policy_rule(rule) {
                        print_policy_rule_warnings(&rule.profile, &issues);
                    }
                }
            }
            Err(e) => return fail(e),
        },
        _ => {
            return fail("setting policy requires --profile, --readers, and --writers together");
        }
    }
    Ok(())
}

fn cmd_sync(store: &str) -> Result<(), ExitCode> {
    let (mut replica, relay) = open_store(store)?;
    let Some(relay) = relay else {
        return fail("store has no relay configured");
    };
    let report = sync_both(&mut replica, &relay).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    println!(
        "pulled={} applied={} pushed={}",
        report.pulled, report.applied, report.pushed
    );
    if let Some(e) = report.pull_error {
        eprintln!("pull warning: {e}");
    }
    if let Some(e) = report.push_error {
        eprintln!("push warning: {e}");
    }
    Ok(())
}

fn cmd_status(store: &str) -> Result<(), ExitCode> {
    let (replica, relay) = open_store(store)?;
    println!("store={}", replica.store_id());
    println!("replica={}", replica.path().display());
    println!(
        "relay={}",
        relay
            .as_ref()
            .map(|r| r.as_string())
            .unwrap_or_else(|| "(none)".into())
    );
    println!(
        "last_pull={}",
        replica
            .get_meta("last_pull_unix")
            .ok()
            .flatten()
            .unwrap_or_else(|| "never".into())
    );
    let conflicts = replica.list_conflicts().unwrap_or_default();
    for (item, heads) in &conflicts {
        let summary: Vec<_> = heads
            .iter()
            .map(|h| format!("{}@{}", &h.author_key_id[..8], h.hlc.wall_ms))
            .collect();
        println!(
            "conflict  {item}  {} values: {}",
            heads.len(),
            summary.join(", ")
        );
    }
    let quarantine = replica.list_quarantine().unwrap_or_default();
    for (op_id, item) in quarantine {
        println!("quarantine  {item}  op={}", &op_id[..16.min(op_id.len())]);
    }
    match replica.current_policy_view() {
        Ok(secretspec_peer::PolicyView::Conflict) => {
            println!("policy-conflict  concurrent policy_set heads");
        }
        Ok(secretspec_peer::PolicyView::Rules(policy)) => {
            for rule in &policy.rules {
                if let Ok(issues) = replica.validate_policy_rule(rule) {
                    if issues.has_unknown() {
                        let listed = issues
                            .unknown
                            .iter()
                            .map(|e| secretspec_peer::policy::format_policy_entry(e))
                            .collect::<Vec<_>>()
                            .join(",");
                        println!(
                            "policy-warning  profile={}  unknown={listed} (named groups are not implemented in format 0)",
                            secretspec_peer::policy::format_policy_entry(&rule.profile)
                        );
                    }
                    if !issues.inactive.is_empty() {
                        let listed = issues
                            .inactive
                            .iter()
                            .map(|e| secretspec_peer::policy::format_policy_entry(e))
                            .collect::<Vec<_>>()
                            .join(",");
                        println!(
                            "policy-warning  profile={}  inactive={listed}",
                            secretspec_peer::policy::format_policy_entry(&rule.profile)
                        );
                    }
                }
            }
        }
        Ok(secretspec_peer::PolicyView::Default) | Err(_) => {}
    }
    for (item, missing) in replica.items_missing_recipients(None).unwrap_or_default() {
        println!(
            "recipient-lag  {item}  missing {} recipient key(s)",
            missing.len()
        );
    }
    match &relay {
        Some(RelayUri::Dir(root)) => {
            let remote: std::collections::HashSet<_> = list_op_files(root)
                .unwrap_or_default()
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            let unpushed = replica.unpushed_op_ids(&remote).unwrap_or_default();
            if !unpushed.is_empty() {
                println!("unpushed  {} ops", unpushed.len());
            }
        }
        Some(RelayUri::Git(remote)) => {
            let work = secretspec_peer::git_relay::default_worktree(store).ok();
            if let Some(work) = work {
                if let Err(e) = secretspec_peer::git_relay::prepare_worktree(remote, &work) {
                    println!("unpushed  (git worktree unavailable: {e})");
                } else {
                    let remote_ids: std::collections::HashSet<_> = list_op_files(&work)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|(id, _)| id)
                        .collect();
                    let unpushed_ops = replica.unpushed_op_ids(&remote_ids).unwrap_or_default();
                    let unpushed_commits =
                        secretspec_peer::git_relay::unpushed_commit_count(&work).unwrap_or(0);
                    if !unpushed_ops.is_empty() {
                        println!("unpushed  {} ops", unpushed_ops.len());
                    }
                    if unpushed_commits > 0 {
                        println!("unpushed  {unpushed_commits} git commits");
                    }
                }
            }
        }
        None => {}
    }
    Ok(())
}

fn cmd_conflicts(store: &str) -> Result<(), ExitCode> {
    let (replica, _) = open_store(store)?;
    for (item, heads) in replica.list_conflicts().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })? {
        for h in heads {
            println!("{item}\t{}\t{}", h.op_id, &h.author_key_id[..16]);
        }
    }
    Ok(())
}

fn cmd_resolve(store: Option<&str>, item: &str, keep: &str) -> Result<(), ExitCode> {
    let store = match store {
        Some(s) => s.to_string(),
        None => item
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(|_| {
                // Prefer SECRETSPEC_PEER_STORE / single store.
                provider_endpoint::resolve_provider_store().unwrap_or_else(|_| {
                    eprintln!("error: pass --store");
                    String::new()
                })
            })
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                eprintln!("error: pass --store");
                ExitCode::from(1)
            })?,
    };
    let (mut replica, relay) = open_store(&store)?;
    replica.resolve_keep(item, keep).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if let Some(relay) = &relay {
        let _ = secretspec_peer::push_from(&replica, relay);
    }
    println!("resolved {item} keeping {keep}");
    Ok(())
}

fn cmd_log(store: &str) -> Result<(), ExitCode> {
    let (replica, _) = open_store(store)?;
    for (item, kind, author, wall, counter) in replica.list_log().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })? {
        println!(
            "{wall}.{counter}\t{kind}\t{item}\t{}",
            &author[..16.min(author.len())]
        );
    }
    Ok(())
}

fn cmd_revoke(store: &str, member: &str) -> Result<(), ExitCode> {
    let (mut replica, relay) = open_store(store)?;
    let debt = replica.rotation_debt(member).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    replica.remove_member(member).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if let Some(relay) = &relay {
        let _ = secretspec_peer::push_from(&replica, relay);
    }
    println!("revoked {member}");
    println!("rotation debt (former member may still hold plaintext):");
    if debt.is_empty() {
        println!("  (no recorded recipient items)");
    } else {
        for item in debt {
            println!("  {item}  — rotate at the vendor, then secretspec set again");
        }
    }
    Ok(())
}

fn cmd_ci_identity(store: &str, name: &str, profiles: &[String]) -> Result<(), ExitCode> {
    let (mut replica, relay) = open_store(store)?;
    let identity = generate_device();
    let member_id = if name.contains(':') {
        name.to_string()
    } else {
        format!("ci:{name}")
    };
    let device = identity.public();
    replica
        .add_member(&member_id, MemberRole::Ci, &device)
        .map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
    let mut policy = replica.current_policy().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    for profile in profiles {
        // Exact profile only — never clone a `*` wildcard into a CI grant.
        let mut rule = policy
            .exact_rule(profile)
            .cloned()
            .unwrap_or_else(|| PolicyRule {
                profile: profile.clone(),
                readers: Vec::new(),
                writers: Vec::new(),
            });
        rule.profile = profile.clone();
        if !rule.readers.iter().any(|r| r == &member_id) {
            rule.readers.push(member_id.clone());
        }
        // Ensure admins remain writers if empty.
        if rule.writers.is_empty() {
            for m in replica.list_members().unwrap_or_default() {
                if m.active && matches!(m.role, MemberRole::Admin) {
                    rule.writers.push(m.member_id);
                }
            }
        }
        for m in replica.list_members().unwrap_or_default() {
            if m.active && matches!(m.role, MemberRole::Admin) {
                if !rule.readers.iter().any(|r| r == &m.member_id) {
                    rule.readers.push(m.member_id.clone());
                }
            }
        }
        policy.upsert_rule(rule);
    }
    replica.set_policy(&policy).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if let Some(relay) = &relay {
        let _ = secretspec_peer::push_from(&replica, relay);
    }
    let bundle = IdentityBundle::from_identity_for_store(
        &identity,
        Some(&member_id),
        Some("ci"),
        Some(store),
    );
    let encoded = bundle.encode_env().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    println!("# export as Actions secret SECRETSPEC_PEER_IDENTITY");
    println!("{encoded}");
    Ok(())
}

fn cmd_ci_bootstrap(store: &str, relay: &str) -> Result<(), ExitCode> {
    validate_store_id(store)?;
    if !secretspec_peer::bootstrap::ci_identity_env_present() {
        return fail(format!(
            "set {} to a CI identity bundle before ci-bootstrap",
            secretspec_peer::CI_IDENTITY_ENV
        ));
    }
    let relay_uri = RelayUri::parse(relay).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    let (identity, _) = resolve_identity(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    // Prefer the CLI --relay; also export so open_or_bootstrap_ci / provider see it.
    unsafe {
        std::env::set_var(secretspec_peer::CI_RELAY_ENV, relay_uri.as_string());
    }
    let db = replica_db_path(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })?;
    if db.exists() {
        // Already bootstrapped: pull with the given relay.
        let (mut replica, _) = open_store(store)?;
        let report = secretspec_peer::pull_into(&mut replica, &relay_uri).map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
        println!(
            "ci replica for '{store}' already present; pulled={} errors={:?}",
            report.pulled, report.pull_error
        );
        return Ok(());
    }
    let _replica = secretspec_peer::bootstrap::bootstrap_ci_replica(store, identity, &relay_uri)
        .map_err(|e| {
            eprintln!("error: {e}");
            ExitCode::from(1)
        })?;
    println!(
        "bootstrapped CI replica for '{store}' from {}",
        relay_uri.as_string()
    );
    Ok(())
}

fn validate_store_id(store: &str) -> Result<(), ExitCode> {
    secretspec_peer::paths::validate_store_id(store).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(1)
    })
}
