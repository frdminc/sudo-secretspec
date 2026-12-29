use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use clap::{Parser, Subcommand, ValueEnum};

// Absolute paths for `sudo`, the privileged broker and the protected config.
// They come from `platform` (per-OS defaults, compile-time overrides) and are
// never resolved through `PATH` or the caller's environment.
use sudo_secretspec_cli::platform::{self, BROKER_PATH, CONFIG_PATH, SUDO};
use sudo_secretspec_cli::version_pair;

#[derive(Debug, Parser)]
#[command(
    name = "sudo-secretspec",
    version,
    about = "Privilege-separated SecretSpec companion"
)]
struct Cli {
    /// Select a configured credential pool (0.21.1-sudo.8+).
    #[arg(long, global = true)]
    pool: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Encrypted whole-vault backup status, capture, and isolated recovery (macOS 0.21.1-sudo.6+;
    /// Linux and NixOS 0.21.1-sudo.10+).
    ///
    /// Requires explicit backup setup; installing the package never creates keys,
    /// schedules a backup, or provisions a remote mirror. Backup failures are
    /// advisory in doctor and do not disable normal credential access.
    Backup {
        #[command(subcommand)]
        command: BackupCmd,
    },
    /// Opt-in encrypted single-writer vault replication (0.21.1-sudo.18+).
    ///
    /// Offline keygen and enrollment signing run unprivileged. Vault enrollment,
    /// checkpoint capture, follower sync, status, and crash-recovery reconciliation
    /// require authenticated sudo (never granted via NOPASSWD sudoers) and keep
    /// relay directory I/O outside the vault lock.
    Replication {
        #[command(subcommand)]
        command: ReplicationCmd,
    },
    /// Declare a new secret in the runtime manifest.
    ///
    /// Creates the declaration only; it assigns no value. Follow with `set`.
    ///
    /// This edits the runtime manifest immediately, so `template-check` will
    /// report drift until you either mirror the declaration into the tracked
    /// declarations file and release it, or undo it with `undeclare`.
    Add {
        name: String,
        /// Human description recorded in the declaration.
        #[arg(long)]
        description: String,
        /// Declare the secret optional, writing `required = false`.
        #[arg(long, conflicts_with = "required")]
        optional: bool,
        /// Declare the secret required, writing `required = true`. Only needed
        /// when the profile's `[defaults]` set `required = false`.
        #[arg(long)]
        required: bool,
        #[arg(long)]
        reason: String,
    },
    Set {
        name: String,
        #[arg(long)]
        reason: String,
    },
    Delete {
        name: String,
        #[arg(long)]
        reason: String,
    },
    /// Remove a declaration this client added at runtime.
    ///
    /// The inverse of `add`. Refuses a name that is in the tracked declaration
    /// template — removing one of those is a review-and-release decision — and
    /// refuses a name that still holds a value, so `delete` comes first.
    Undeclare {
        name: String,
        #[arg(long)]
        reason: String,
    },
    Get {
        /// Emit an audited binary result (0.21.1-sudo.8+): M for missing, or V followed by value bytes.
        #[arg(long)]
        machine: bool,
        name: String,
        #[arg(long)]
        reason: String,
    },
    Check {
        #[arg(long)]
        reason: String,
    },
    Export {
        #[arg(long)]
        reason: String,
    },
    /// Compare the runtime manifest against the tracked declaration template.
    ///
    /// Reports drift between `<vault>/secretspec.toml` (what the broker
    /// actually resolves from) and the `declarations` file recorded in the
    /// root-owned config (what review sees in git). Reads no secret values.
    TemplateCheck {
        #[arg(long)]
        reason: String,
    },
    /// Emit a JSON Schema of the runtime manifest's typed shape.
    ///
    /// Declared names and whether each is required — never values, and not
    /// descriptions either: `codegen`'s emitter writes only the `type` key
    /// per property. The profile is the one recorded in the root-owned
    /// config, not a caller flag: an arbitrary profile would enumerate
    /// shapes the boundary is not configured for.
    Schema {
        #[arg(long)]
        reason: String,
    },
    /// Emit the runtime manifest's exact bytes (declarations only, never
    /// values).
    ///
    /// Value-free (0.21.1-sudo.7+): the manifest holds names, requiredness,
    /// descriptions and source ordering, never secret values. Redirecting the
    /// output over the tracked declaration template resyncs it byte-for-byte,
    /// which is the property `template-check`'s raw comparison depends on.
    ExportDeclarations {
        #[arg(long)]
        reason: String,
    },
    Run {
        /// Resolve only this scope from the protected manifest (0.21.1-sudo.8+).
        #[arg(long, value_parser = sudo_secretspec_cli::broker::parse_scope)]
        scope: Option<String>,
        #[arg(long)]
        reason: String,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    Restore {
        name: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        reason: String,
    },
    Destroy {
        name: String,
        #[arg(long)]
        reason: String,
    },
    /// Apply a reviewed declaration amendment to an existing vault (0.21.1-sudo.16+).
    ///
    /// Requires authenticated sudo. Use --recover to reconcile an interrupted
    /// amendment before continuing any broker or lifecycle operations.
    AmendDeclarations {
        /// Full reviewed declaration TOML at an absolute canonical path.
        #[arg(long, required_unless_present = "recover", conflicts_with = "recover")]
        reviewed_manifest: Option<PathBuf>,
        /// SHA-256 of the exact reviewed declaration file.
        #[arg(long, required_unless_present = "recover", conflicts_with = "recover")]
        reviewed_sha256: Option<String>,
        /// SHA-256 of the exact current runtime declaration bytes.
        #[arg(long, required_unless_present = "recover", conflicts_with = "recover")]
        expected_runtime_sha256: Option<String>,
        #[arg(long)]
        recover: bool,
        #[arg(long)]
        reason: String,
    },
    /// Install or adopt the privileged boundary.
    ///
    /// Typical short form:
    ///   sudo-secretspec install
    ///   sudo-secretspec install --adopt-existing
    Install {
        /// Declaration TOML. Optional: auto-detected or prompted.
        #[arg(long)]
        declarations: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        /// Adopt an existing vault/service identity instead of creating one.
        ///
        /// Only needed for a vault found by path scan, including the retired
        /// wrapper's. A vault named by the installed config is adopted without
        /// this flag, since the boundary itself recorded it.
        #[arg(long)]
        adopt_existing: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        service_user: Option<String>,
        #[arg(long)]
        service_group: Option<String>,
        #[arg(long)]
        operator: Option<String>,
        /// Manifest profile the broker resolves secrets from.
        ///
        /// Recorded in the root-owned config rather than read from the
        /// environment at operation time, so the profile cannot be chosen by
        /// whoever calls the broker. Defaults to `default`.
        #[arg(long)]
        profile: Option<String>,
        /// Never prompt; fail if required values cannot be defaulted.
        #[arg(long)]
        non_interactive: bool,
    },
    /// Remove the privileged boundary this installer owns.
    ///
    /// Leaves the vault and the service identity alone unless asked; both
    /// outlive any single install.
    ///
    /// Typical short form:
    ///   sudo-secretspec uninstall --dry-run
    ///   sudo-secretspec uninstall
    Uninstall {
        #[arg(long)]
        dry_run: bool,
        /// Also delete the vault directory and every secret in it.
        #[arg(long)]
        purge_vault: bool,
        /// Also delete the service user and group.
        #[arg(long)]
        remove_service_user: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Never prompt; the opt-in flags are taken as the confirmation.
        #[arg(long)]
        non_interactive: bool,
    },
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Executable search path of the unprivileged caller.
        ///
        /// Set by the public client when it elevates: `sudo` replaces `PATH`
        /// with the policy's `secure_path`, so the privileged process cannot
        /// otherwise tell which `sudo-secretspec` the operator would run. It
        /// only widens the shadow scan and is not an operator-facing knob.
        #[arg(long, hide = true)]
        caller_path: Option<OsString>,
        /// Path of a package-manager build staged but not installed.
        ///
        /// Set by the public client alongside `--available-version`. Like
        /// `caller_path` this is a fact the privileged process cannot safely
        /// collect for itself, not an operator-facing knob.
        #[arg(long, hide = true)]
        available_path: Option<PathBuf>,
        /// Version that staged build reports.
        #[arg(long, hide = true, requires = "available_path")]
        available_version: Option<String>,
    },
    /// Verify the audit ledger's hash chain and report its tip.
    ///
    /// Reads no secret and takes no reason: its whole job is to prove the
    /// ledger is intact. Record the reported tip hash outside the vault and
    /// compare it on later runs -- that external pin is what gives
    /// tamper-evidence against a principal who can write the ledger.
    AuditVerify,
    /// Rotate the audit ledger to start a fresh chain without touching secrets (0.21.1-sudo.18+).
    ///
    /// Requires authenticated sudo (never granted via NOPASSWD sudoers). Moves
    /// `broker-audit.sqlite3` (its SQLite sidecars, and unlocked `.inflight`
    /// markers) into a root-only archive directory — or discards them with
    /// `--discard` — and initializes a fresh empty ledger owned by the service
    /// user. Leaves `secrets.db`, `secretspec.toml`, and
    /// `broker-history.sqlite3` untouched.
    AuditRotate {
        /// Discard the rotated audit ledger instead of archiving it.
        #[arg(long)]
        discard: bool,
        /// Archive destination directory (root-only, absolute, must not exist yet).
        #[arg(long, conflicts_with = "discard")]
        archive_dir: Option<PathBuf>,
        /// Skip the interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    Rollback {
        snapshot: PathBuf,
    },
    #[command(hide = true, name = "__broker")]
    Broker {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Print the sudoers policy for this platform's boundary.
    ///
    /// Consumed by the NixOS module (import-from-derivation) so the module's
    /// sudoers text and the compiled-in broker path cannot drift. Runs as the
    /// public client, never through the broker, so it is outside the privileged
    /// allowlist. Reads nothing, writes only stdout.
    #[command(hide = true, name = "print-sudoers")]
    PrintSudoers {
        /// Operator granted the NOPASSWD broker rules.
        #[arg(long)]
        operator: String,
        /// Service user the broker runs as.
        #[arg(long)]
        service_user: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ReplicationKeyKind {
    Root,
    Writer,
    Recipient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ReplicationRoleArg {
    Writer,
    Follower,
}

#[derive(Debug, Subcommand)]
enum ReplicationCmd {
    /// Generate a private key (`0600`) for offline root, online writer, or age recipient.
    /// Prints only the public key or recipient string.
    Keygen {
        #[arg(long, value_enum)]
        kind: ReplicationKeyKind,
        #[arg(long)]
        output: PathBuf,
    },
    /// Sign an offline enrollment document with the root Ed25519 key and print its SHA-256 digest.
    SignEnrollment {
        #[arg(long)]
        root_key: PathBuf,
        #[arg(long)]
        group: uuid::Uuid,
        #[arg(long, default_value = "1")]
        epoch: std::num::NonZeroU64,
        /// 64-hex digest of the preceding enrollment (required when epoch > 1).
        #[arg(long)]
        previous: Option<String>,
        /// 64-hex Ed25519 verifying key of the online writer.
        #[arg(long)]
        writer_pubkey: String,
        /// Enrolled age X25519 recipient (`age1...`, repeatable).
        #[arg(long = "recipient", required = true)]
        recipients: Vec<String>,
        /// Enrolled opaque slot UUID (repeatable).
        #[arg(long = "slot", required = true)]
        slots: Vec<uuid::Uuid>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Show value-free vault replication status (requires authenticated sudo).
    Status,
    /// Enroll this vault as a single writer or follower for a pinned group (requires authenticated sudo).
    Enroll {
        #[arg(long, value_enum)]
        role: ReplicationRoleArg,
        #[arg(long)]
        group: uuid::Uuid,
        #[arg(long)]
        root_pubkey: String,
        #[arg(long)]
        enrollment_digest: String,
        #[arg(
            long,
            required_unless_present = "stdin_payload",
            conflicts_with = "stdin_payload"
        )]
        enrollment: Option<PathBuf>,
        /// Map an enrolled slot UUID to a locally declared secret name: `<UUID>=<NAME>` (repeatable).
        #[arg(long = "slot", required = true)]
        slots: Vec<String>,
        #[arg(long, conflicts_with = "stdin_payload")]
        writer_key: Option<PathBuf>,
        #[arg(long, conflicts_with = "stdin_payload")]
        recipient_key: Option<PathBuf>,
        #[arg(long, hide = true)]
        stdin_payload: bool,
    },
    /// Writer: capture a sealed checkpoint of enrolled slots, confirm audit, and publish to a local relay directory.
    Capture {
        #[arg(
            long,
            required_unless_present = "pipe_relay",
            conflicts_with = "pipe_relay"
        )]
        relay: Option<PathBuf>,
        #[arg(
            long,
            required_unless_present = "reason_sha256",
            conflicts_with = "reason_sha256"
        )]
        reason: Option<String>,
        #[arg(long, hide = true)]
        reason_sha256: Option<String>,
        #[arg(long, hide = true)]
        client: Option<String>,
        #[arg(long, hide = true)]
        pipe_relay: bool,
    },
    /// Follower: fetch sealed checkpoints from a local relay directory, audit before decrypting, apply, and confirm.
    Sync {
        #[arg(
            long,
            required_unless_present = "pipe_relay",
            conflicts_with = "pipe_relay"
        )]
        relay: Option<PathBuf>,
        #[arg(
            long,
            required_unless_present = "reason_sha256",
            conflicts_with = "reason_sha256"
        )]
        reason: Option<String>,
        #[arg(long, hide = true)]
        reason_sha256: Option<String>,
        #[arg(long, hide = true)]
        client: Option<String>,
        #[arg(long, hide = true)]
        pipe_relay: bool,
    },
    /// Reconcile an interrupted replication audit receipt on this vault (requires authenticated sudo).
    Reconcile,
}

#[derive(Debug, Subcommand)]
enum BackupCmd {
    /// Read the root-owned health summary without opening the vault (macOS 0.21.1-sudo.6+, Linux 0.21.1-sudo.10+).
    Status,
    /// Capture and replicate a validated snapshot; requires sudo authentication (macOS 0.21.1-sudo.6+, Linux 0.21.1-sudo.10+).
    Run,
    /// Decrypt one full commit into a new isolated directory; requires sudo (macOS 0.21.1-sudo.6+, Linux 0.21.1-sudo.10+).
    ///
    /// Never overwrites the live vault. Validate the isolated restore before an
    /// operator promotes it. COMMIT must be the full 40-character Git object ID.
    Restore {
        commit: String,
        destination: PathBuf,
    },
}

/// True when this process is the installed privileged broker, i.e. it was
/// reached through the NOPASSWD sudoers rule rather than the public client.
///
/// The two ways of not knowing are **not** the same, and collapsing them is
/// what made this fail open. Keep the asymmetry:
///
/// - `canonicalize(BROKER_PATH)` fails → no broker is installed → this process
///   cannot be it → `false`. This is what lets the Homebrew `libexec`
///   bootstrap run `install` at all, on a machine with no boundary yet.
/// - `current_exe()` fails → we cannot identify ourselves → `true`, refusing
///   boundary lifecycle. The allowlist in `main` is presented as the layer that
///   catches a sudoers mistake, so it has to fail closed when it cannot tell.
fn invoked_as_privileged_broker() -> bool {
    match (std::env::current_exe(), std::fs::canonicalize(BROKER_PATH)) {
        (Ok(me), Ok(broker)) => std::fs::canonicalize(me)
            .map(|me| me == broker)
            .unwrap_or(true),
        (Err(_), _) => true,
        (_, Err(_)) => false,
    }
}

fn main() {
    // The production check runs at compile time in platform.rs.
    #[cfg(feature = "test-boundary")]
    assert!(
        !platform::BROKER_PATH.starts_with("/usr/local")
            && !platform::CONFIG_PATH.starts_with("/usr/local")
            && platform::DEFAULT_VAULT.starts_with("/opt/sudo-secretspec-test"),
        "test-boundary build resolved to the operational prefix"
    );
    let cli = Cli::parse();

    // The libexec path is NOPASSWD for the operator. Boundary lifecycle must
    // stay behind an interactive authentication, so refuse anything other than
    // the mediated operations when we were invoked through that path.
    //
    // This is an allowlist, deliberately: `install`, `rollback` and `uninstall`
    // are refused here by not appearing, and any lifecycle command added later
    // inherits the refusal instead of having to remember to ask for it.
    if invoked_as_privileged_broker() && !matches!(cli.cmd, Cmd::Broker { .. } | Cmd::Doctor { .. })
    {
        eprintln!(
            "sudo-secretspec: the privileged broker path serves only __broker and doctor;\n\
             run install/rollback through {} so they require\n\
             interactive authentication",
            platform::client_path(platform::host())
        );
        std::process::exit(2);
    }

    let selector = cli.pool.as_deref();
    if selector.is_some()
        && matches!(
            cli.cmd,
            Cmd::Backup { .. }
                | Cmd::Doctor { .. }
                | Cmd::AmendDeclarations { .. }
                | Cmd::Install { .. }
                | Cmd::Rollback { .. }
                | Cmd::Uninstall { .. }
        )
    {
        eprintln!("sudo-secretspec: this command does not take --pool");
        std::process::exit(2);
    }
    match cli.cmd {
        Cmd::Backup { command } => backup_command(command),
        Cmd::Replication { command } => run_replication(selector, command),
        Cmd::Add {
            name,
            description,
            optional,
            required,
            reason,
        } => lifecycle_add(selector, &name, &description, optional, required, &reason),
        Cmd::Set { name, reason } => lifecycle(selector, "set", &name, &reason),
        Cmd::Delete { name, reason } => lifecycle(selector, "delete", &name, &reason),
        Cmd::Undeclare { name, reason } => lifecycle(selector, "undeclare", &name, &reason),
        Cmd::Get {
            name,
            reason,
            machine,
        } => {
            if machine {
                // Keep the existing noninteractive source-get grant. The caller
                // must require a successful exit before interpreting the frame.
                let error = source_command(selector, "get", &name, &reason)
                    .arg("--machine")
                    .exec();
                eprintln!("cannot invoke broker: {error}");
                std::process::exit(2);
            }
            lifecycle(selector, "get", &name, &reason);
        }
        Cmd::Check { reason } => lifecycle(selector, "check", "", &reason),
        Cmd::Export { reason } => lifecycle(selector, "export", "", &reason),
        Cmd::TemplateCheck { reason } => lifecycle(selector, "template-check", "", &reason),
        Cmd::Schema { reason } => lifecycle(selector, "schema", "", &reason),
        Cmd::ExportDeclarations { reason } => {
            lifecycle(selector, "export-declarations", "", &reason)
        }
        Cmd::Restore {
            name,
            to,
            force,
            all,
            reason,
        } => lifecycle_restore(selector, name, &to, force, all, &reason),
        Cmd::Destroy { name, reason } => lifecycle_destroy(selector, &name, &reason),
        Cmd::Run {
            reason,
            scope,
            command,
        } => run_target(selector, &reason, scope.as_deref(), &command),
        Cmd::AmendDeclarations {
            reviewed_manifest,
            reviewed_sha256,
            expected_runtime_sha256,
            recover,
            reason,
        } => {
            require_imperative_installer("amend-declarations");
            if unsafe { libc::geteuid() } != 0 {
                let mut cmd = authenticated_sudo();
                cmd.arg(platform::client_path(platform::host()))
                    .arg("amend-declarations")
                    .arg("--reason")
                    .arg(&reason);
                if recover {
                    cmd.arg("--recover");
                } else {
                    cmd.arg("--reviewed-manifest")
                        .arg(reviewed_manifest.as_ref().expect("required by clap"))
                        .arg("--reviewed-sha256")
                        .arg(reviewed_sha256.as_ref().expect("required by clap"))
                        .arg("--expected-runtime-sha256")
                        .arg(expected_runtime_sha256.as_ref().expect("required by clap"));
                }
                eprintln!(
                    "sudo-secretspec: cannot elevate declaration amendment: {}",
                    cmd.exec()
                );
                std::process::exit(2);
            }
            let amendment = if recover {
                None
            } else {
                Some(sudo_secretspec_cli::declarations::Amendment {
                    path: reviewed_manifest.as_deref().expect("required by clap"),
                    reviewed_sha: reviewed_sha256.as_deref().expect("required by clap"),
                    runtime_sha: expected_runtime_sha256
                        .as_deref()
                        .expect("required by clap"),
                })
            };
            use sudo_secretspec_cli::declarations::AmendmentOutcome;
            let message = match sudo_secretspec_cli::declarations::run(amendment, &reason) {
                Ok(AmendmentOutcome::Applied) => "Declaration amendment applied.",
                Ok(AmendmentOutcome::Kept) => "Recovery kept the committed declaration amendment.",
                Ok(AmendmentOutcome::RolledBack) => "Recovery restored the previous declarations.",
                Ok(AmendmentOutcome::Discarded) => {
                    "Recovery cleared a journal created before changes."
                }
                Err(e) => {
                    eprintln!("sudo-secretspec: declaration amendment: {e}");
                    std::process::exit(2);
                }
            };
            println!("{message} Run template-check to verify exact bytes.");
        }
        Cmd::Install {
            declarations,
            dry_run,
            adopt_existing,
            vault,
            service_user,
            service_group,
            operator,
            profile,
            non_interactive,
        } => run_install(
            sudo_secretspec_cli::install::InstallRequest::from_cli(
                declarations,
                dry_run,
                adopt_existing,
            ),
            vault,
            service_user,
            service_group,
            operator,
            profile,
            non_interactive,
        ),
        Cmd::Uninstall {
            dry_run,
            purge_vault,
            remove_service_user,
            config,
            non_interactive,
        } => run_uninstall(
            dry_run,
            purge_vault,
            remove_service_user,
            config,
            non_interactive,
        ),
        Cmd::Doctor {
            json,
            config,
            caller_path,
            available_path,
            available_version,
        } => doctor(
            json,
            config,
            caller_path,
            available_path
                .zip(available_version)
                .map(|(path, version)| sudo_secretspec_cli::AvailableBuild { path, version }),
        ),
        Cmd::AuditVerify => audit_verify(selector),
        Cmd::AuditRotate {
            discard,
            archive_dir,
            yes,
        } => run_audit_rotate(selector, discard, archive_dir, yes),
        Cmd::Rollback { snapshot } => {
            require_imperative_installer("rollback");
            if unsafe { libc::geteuid() } != 0 {
                let status = authenticated_sudo()
                    .arg(self_exe())
                    .arg("rollback")
                    .arg(&snapshot)
                    .status();
                match status {
                    Ok(s) if s.success() => return,
                    Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                    Err(e) => {
                        eprintln!("cannot elevate rollback: {e}");
                        std::process::exit(2);
                    }
                }
            }
            if let Err(e) = sudo_secretspec_cli::rollback::run(&snapshot) {
                eprintln!("rollback denied: {e}");
                std::process::exit(2);
            }
        }
        Cmd::Broker { mut args } => {
            if let Some(pool) = selector {
                args.push("--pool".into());
                args.push(pool.into());
            }
            if let Err(code) = sudo_secretspec_cli::broker::dispatch(&args) {
                std::process::exit(code);
            }
        }
        Cmd::PrintSudoers {
            operator,
            service_user,
        } => {
            let policy = match selector {
                Some(pool) => {
                    sudo_secretspec_cli::install::named_pool_grants(&operator, &service_user, pool)
                }
                None => sudo_secretspec_cli::install::sudoers_text_for_platform(
                    &operator,
                    &service_user,
                ),
            };
            match policy {
                Ok(text) => print!("{text}"),
                Err(message) => {
                    eprintln!("sudo-secretspec: {message}");
                    std::process::exit(2);
                }
            }
        }
    }
}

fn backup_command(command: BackupCmd) {
    use sudo_secretspec_cli::backup;
    if matches!(command, BackupCmd::Status) {
        match backup::read_health() {
            Ok(health) => {
                // Serialize the typed allowlist, never the original JSON: unknown
                // fields such as plaintext fingerprints must not be disclosed.
                println!("{}", serde_json::to_string_pretty(&health).unwrap());
                let findings = backup::findings(Ok(health), time::OffsetDateTime::now_utc());
                for finding in &findings {
                    print_finding("advisory", finding);
                }
                if backup_status_needs_attention(&findings) {
                    std::process::exit(1);
                }
                return;
            }
            Err(error) => {
                for finding in backup::findings(Err(error), time::OffsetDateTime::now_utc()) {
                    print_finding("advisory", &finding);
                }
                std::process::exit(1);
            }
        }
    }
    let mut helper_args = Vec::<OsString>::new();
    let mut public_args = vec![OsString::from("backup")];
    match command {
        BackupCmd::Run => {
            helper_args.push("once".into());
            public_args.push("run".into());
        }
        BackupCmd::Restore {
            commit,
            destination,
        } => {
            if !backup::valid_commit(&commit)
                || !destination.is_absolute()
                || destination
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                eprintln!(
                    "backup restore requires a full lowercase commit ID and an absolute isolated destination"
                );
                std::process::exit(2);
            }
            public_args.extend([
                "restore".into(),
                commit.clone().into(),
                destination.clone().into_os_string(),
            ]);
            helper_args.extend([
                "restore".into(),
                commit.into(),
                destination.into_os_string(),
            ]);
        }
        BackupCmd::Status => unreachable!(),
    }
    if unsafe { libc::geteuid() } != 0 {
        let status = authenticated_sudo()
            .arg(self_exe())
            .args(public_args)
            .status();
        match status {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(_) => {
                eprintln!("cannot authenticate backup operation");
                std::process::exit(2);
            }
        }
    }
    if let Err(message) = backup::validate_helper_installation() {
        eprintln!("backup unavailable: {message}");
        std::process::exit(2);
    }
    let status = backup::helper_command(platform::host(), &helper_args).status();
    match status {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(_) => {
            eprintln!("cannot execute installed backup helper");
            std::process::exit(2);
        }
    }
}

fn backup_status_needs_attention(findings: &[sudo_secretspec_cli::Finding]) -> bool {
    findings
        .iter()
        .any(|finding| finding.code != "BACKUP_HISTORICAL_UNRESOLVED")
}

/// NixOS owns its boundary declaratively; macOS and ordinary Linux use the
/// imperative lifecycle. Refuse before elevation when this host or build is
/// managed by the NixOS module.
fn require_imperative_installer(command: &str) {
    if let Some(message) = platform::lifecycle_refusal(command) {
        eprintln!("sudo-secretspec: {message}");
        std::process::exit(2);
    }
}

fn self_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sudo-secretspec"))
}

fn privileged_broker() -> PathBuf {
    let candidate = PathBuf::from(BROKER_PATH);
    if candidate.is_file() {
        candidate
    } else {
        self_exe()
    }
}

fn is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn prompt_line(label: &str, default: Option<&str>) -> Option<String> {
    if !is_tty() {
        return default.map(str::to_string);
    }
    let mut stdout = io::stdout();
    match default {
        Some(d) if !d.is_empty() => {
            let _ = write!(stdout, "{label} [{d}]: ");
        }
        _ => {
            let _ = write!(stdout, "{label}: ");
        }
    }
    let _ = stdout.flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return default.map(str::to_string);
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        default.map(str::to_string)
    } else {
        Some(trimmed.to_string())
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> bool {
    if !is_tty() {
        return default_yes;
    }
    let def = if default_yes { "Y/n" } else { "y/N" };
    let mut stdout = io::stdout();
    let _ = write!(stdout, "{label} [{def}]: ");
    let _ = stdout.flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return default_yes;
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "" => default_yes,
        "y" | "yes" => true,
        "n" | "no" => false,
        _ => default_yes,
    }
}

fn resolve_declarations(
    declarations: Option<PathBuf>,
    non_interactive: bool,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = declarations {
        if p.is_file() && !p.is_symlink() {
            return Ok(Some(p));
        } else {
            return Err(format!("declarations not found: {}", p.display()));
        }
    }
    if let Ok(p) = std::env::var("SUDO_SECRETSPEC_DECLARATIONS") {
        let p = PathBuf::from(p);
        if p.is_file() && !p.is_symlink() {
            return Ok(Some(p));
        } else {
            return Err(format!("declarations not found: {}", p.display()));
        }
    }
    let pwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    for name in ["secretspec.toml", "secrets.toml"] {
        let cand = pwd.join(name);
        if cand.is_file() && !cand.is_symlink() {
            if !non_interactive && is_tty() {
                if prompt_yes_no(&format!("Use declarations at {}?", cand.display()), true) {
                    return Ok(Some(cand));
                }
            } else {
                return Ok(Some(cand));
            }
        }
    }
    if non_interactive || !is_tty() {
        return Ok(None);
    }
    let typed = prompt_line("Path to declarations TOML (leave blank to skip)", None);
    match typed {
        Some(t) if !t.trim().is_empty() => {
            let path = PathBuf::from(t);
            if path.is_file() && !path.is_symlink() {
                Ok(Some(path))
            } else {
                Err(format!("declarations not found: {}", path.display()))
            }
        }
        _ => Ok(None),
    }
}

fn detect_existing_vault() -> Option<sudo_secretspec_cli::install::ExistingVault> {
    sudo_secretspec_cli::install::detect_existing_vault(Path::new(CONFIG_PATH), |path| {
        path.is_dir() && !path.is_symlink()
    })
}

fn run_install(
    mut req: sudo_secretspec_cli::install::InstallRequest,
    vault: Option<PathBuf>,
    service_user: Option<String>,
    service_group: Option<String>,
    operator: Option<String>,
    profile: Option<String>,
    non_interactive: bool,
) {
    require_imperative_installer("install");
    if platform::host() == platform::Host::Linux && !Path::new(SUDO).is_file() {
        eprintln!(
            "install denied: Linux install requires {SUDO}; install the sudo package before retrying"
        );
        std::process::exit(2);
    }
    // Before anything else, and before elevating: an install that would copy
    // the installed boundary onto itself is refused here rather than after the
    // operator has authenticated. `install::run` repeats this check as root and
    // that copy is the authoritative one; this avoids an authentication
    // prompt for an answer already known.
    if let Err(e) = sudo_secretspec_cli::install::preflight_media(None) {
        eprintln!("install denied: {e}");
        std::process::exit(2);
    }

    req.declarations = match resolve_declarations(req.declarations.take(), non_interactive) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("install denied: {e}");
            std::process::exit(2);
        }
    };

    if let Some(existing) = detect_existing_vault()
        && vault.is_none()
    {
        // Adopting is the default only when the installed root-owned config
        // named this vault -- the boundary vouching for the store it already
        // serves from, which makes a reinstall an upgrade rather than a trust
        // decision. Upgrades are the common case (a fresh install happens once
        // per host), and refusing them taught scripts to "fix" the refusal by
        // deleting the vault.
        //
        // A path-scanned vault keeps demanding the flag. There the vault is a
        // guess, and one of the candidates is the retired wrapper's store that
        // migration deliberately leaves on disk -- silently binding a new
        // boundary to retired secrets is exactly what `detect_existing_vault`
        // exists to prevent. Announce the automatic adoption either way, so an
        // operator who believed they were installing clean finds out here.
        let adopt_by_default = sudo_secretspec_cli::install::adopts_without_flag(existing.origin);
        if req.adopt_existing
            || adopt_by_default
            || (!non_interactive
                && is_tty()
                && prompt_yes_no(
                    &format!(
                        "Found existing vault at {}. Adopt it?",
                        existing.vault.display()
                    ),
                    true,
                ))
        {
            if adopt_by_default && !req.adopt_existing {
                eprintln!(
                    "adopting the installed vault at {} (recorded in {}); \
                     pass --vault to install elsewhere",
                    existing.vault.display(),
                    CONFIG_PATH,
                );
            }
            req.adopt_existing = true;
            req.vault = existing.vault;
            req.service_user = existing.service_user;
            req.service_group = existing.service_group;
        }
    }

    if let Some(v) = vault {
        req.vault = v;
    }
    if let Some(u) = service_user {
        req.service_user = u;
    }
    if let Some(g) = service_group {
        req.service_group = g;
    }
    if let Some(p) = profile {
        req.profile = p;
    }
    if let Some(o) = operator {
        req.operator = o;
    } else if !non_interactive
        && is_tty()
        && let Some(o) = prompt_line("Operator username for sudoers", Some(&req.operator))
    {
        req.operator = o;
    }

    // Install itself needs interactive sudo/Touch ID, not NOPASSWD -n.
    if unsafe { libc::geteuid() } != 0 {
        let mut cmd = authenticated_sudo();
        cmd.arg(self_exe()).arg("install");
        if let Some(decl) = &req.declarations {
            cmd.arg("--declarations").arg(decl);
        }
        let status = cmd
            .args(if req.dry_run {
                vec!["--dry-run"]
            } else {
                vec![]
            })
            .args(if req.adopt_existing {
                vec!["--adopt-existing"]
            } else {
                vec![]
            })
            .arg("--vault")
            .arg(&req.vault)
            .arg("--service-user")
            .arg(&req.service_user)
            .arg("--service-group")
            .arg(&req.service_group)
            .arg("--operator")
            .arg(&req.operator)
            .arg("--profile")
            .arg(&req.profile)
            .arg("--non-interactive")
            .status();
        match status {
            Ok(s) if s.success() => return,
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("cannot elevate install: {e}");
                std::process::exit(2);
            }
        }
    }
    if let Err(e) = sudo_secretspec_cli::install::run(req) {
        eprintln!("install denied: {e}");
        std::process::exit(2);
    }
}

fn run_uninstall(
    dry_run: bool,
    purge_vault: bool,
    remove_service_user: bool,
    config: Option<PathBuf>,
    non_interactive: bool,
) {
    require_imperative_installer("uninstall");
    // Confirm here, while still unprivileged and still attached to the
    // operator's terminal. The elevated re-exec below passes
    // `--non-interactive`, so this is the only place a prompt can happen —
    // and both of these destroy state that outlives the install.
    if !non_interactive && !dry_run && is_tty() {
        if purge_vault
            && !prompt_yes_no(
                "Delete the vault and every secret in it? This cannot be undone.",
                false,
            )
        {
            eprintln!("uninstall aborted");
            std::process::exit(2);
        }
        if remove_service_user
            && !prompt_yes_no(
                "Delete the service user and group? Other tools may still depend on them.",
                false,
            )
        {
            eprintln!("uninstall aborted");
            std::process::exit(2);
        }
    }

    // Uninstall is boundary lifecycle: interactive sudo/Touch ID, never the
    // NOPASSWD broker path.
    if unsafe { libc::geteuid() } != 0 {
        let mut cmd = authenticated_sudo();
        cmd.arg(self_exe()).arg("uninstall");
        if dry_run {
            cmd.arg("--dry-run");
        }
        if purge_vault {
            cmd.arg("--purge-vault");
        }
        if remove_service_user {
            cmd.arg("--remove-service-user");
        }
        if let Some(cfg) = &config {
            cmd.arg("--config").arg(cfg);
        }
        cmd.arg("--non-interactive");
        match cmd.status() {
            Ok(s) if s.success() => return,
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("cannot elevate uninstall: {e}");
                std::process::exit(2);
            }
        }
    }

    let req = sudo_secretspec_cli::uninstall::UninstallRequest {
        dry_run,
        purge_vault,
        remove_service_user,
        config: config.unwrap_or_else(|| PathBuf::from(CONFIG_PATH)),
    };
    if let Err(e) = sudo_secretspec_cli::uninstall::run(req) {
        eprintln!("uninstall denied: {e}");
        std::process::exit(2);
    }
}

/// Hash the operator's reason before it crosses the privilege boundary.
///
/// The reason used to be passed to the broker as plaintext in argv, where
/// `ps` and `KERN_PROCARGS2` expose it to every process running as the same
/// user, and where it also lands in shell history — while the design's stated
/// invariant is that only `SHA-256(reason)` is ever stored. Hashing here keeps
/// the prose inside the unprivileged process that already had it.
///
/// The non-empty check stays on this side: it must not be possible to satisfy
/// the gate by sending `SHA-256("")`, and the broker rejects that digest too.
fn reason_digest_or_exit(reason: &str) -> String {
    sudo_secretspec_cli::broker::reason_sha256(reason).unwrap_or_else(|| {
        eprintln!("sudo-secretspec: --reason must not be empty");
        std::process::exit(2);
    })
}

/// The most of a broker's stderr kept for [`broker_hint`]. Its own messages are
/// a line or two; the cap only bounds a broker that misbehaves.
const BROKER_STDERR_KEPT: usize = 64 * 1024;

/// Run a broker command with its stderr passed straight through to ours as it
/// arrives, keeping a copy so a failure can be explained by what the broker
/// actually said rather than by guessing from its exit code.
///
/// stdin and stdout stay inherited: `get` streams the secret value straight to
/// the caller's stdout, and capturing it here would put a copy in this process.
fn run_broker(command: &mut Command) -> io::Result<(ExitStatus, String)> {
    let mut child = command.stderr(Stdio::piped()).spawn()?;
    let mut kept = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        let mut chunk = [0u8; 4096];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let _ = io::stderr().lock().write_all(&chunk[..n]);
                    let room = BROKER_STDERR_KEPT.saturating_sub(kept.len());
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
    let status = child.wait()?;
    Ok((status, String::from_utf8_lossy(&kept).into_owned()))
}

/// A hint for a broker exit whose cause the broker's own message does not make
/// obvious, chosen from what the broker said. `None` when its message is enough.
///
/// Exit 2 is the broker's generic refusal, and used to get one hint whatever it
/// said: the hint below about an old boundary was printed after
/// `database is locked` and after `audit denied: invalid secret name`, sending
/// the operator to re-install over a problem that had nothing to do with it.
fn broker_hint(code: i32, broker_stderr: &str) -> Option<&'static str> {
    if code != 2 {
        return None;
    }
    // The client and the broker are installed as a pair, but the Homebrew keg
    // ships a bootstrap binary that can be newer than the installed broker. An
    // older broker rejects `--reason-sha256` with clap's usage exit, which
    // otherwise reads as an unexplained argument error. Deliberately *not* a
    // retry with plaintext: falling back would hand an attacker who can
    // downgrade the broker a way to get the prose back.
    //
    // Only clap's own unknown-argument wording counts. The broker's validation
    // message for a bad digest also names the flag and is not this problem.
    if broker_stderr.contains("unexpected argument '--reason-sha256'")
        || broker_stderr.contains("Found argument '--reason-sha256'")
    {
        return Some(
            "sudo-secretspec: the installed boundary predates this client (it rejects \
             '--reason-sha256'); re-run `sudo-secretspec install`",
        );
    }
    // SQLite's own words, which the broker passes through. The audit ledger
    // allows one writer at a time and the broker waits a bounded time for it.
    if broker_stderr.contains("database is locked") {
        return Some(if broker_stderr.contains("audit attempt failed") {
            "sudo-secretspec: another broker call is holding the audit ledger and this one gave \
             up waiting, so nothing ran; retry in a few seconds. If it keeps happening, \
             `sudo-secretspec doctor` names a stalled holder"
        } else {
            "sudo-secretspec: another broker call is holding one of the vault's databases and \
             this one gave up waiting; retry in a few seconds. If it keeps happening, \
             `sudo-secretspec doctor` names a stalled holder"
        });
    }
    None
}

/// A broker killed by a signal has no status: whether it changed anything is unknown.
const UNKNOWN_OUTCOME: i32 = 125;

/// Report a broker exit, adding a hint where [`broker_hint`] has one.
fn exit_from_broker(code: i32, broker_stderr: &str) -> ! {
    if let Some(hint) = broker_hint(code, broker_stderr) {
        eprintln!("{hint}");
    }
    std::process::exit(code);
}

/// `sudo` for a command that needs the operator to authenticate.
///
/// `-k` with a command asks every time and records nothing. The policy's
/// `timestamp_timeout=0` is not enough on sudo-rs, which still writes a session
/// record that a later `sudo` can use without a password.
fn authenticated_sudo() -> Command {
    let mut cmd = Command::new(SUDO);
    cmd.arg("-k");
    cmd
}

/// Gate every mediated verb before reading its pool configuration or starting
/// sudo. The frame keeps the default and named-pool policy shapes distinct.
fn pool_command(selector: Option<&str>, verb: &str, noninteractive: bool) -> Command {
    let broker_version = version_pair::installed_broker_version();
    let version_error =
        version_pair::mismatch(Some(version_pair::VERSION), broker_version.as_deref()).or_else(
            || {
                if platform::host() == platform::Host::NixOs {
                    return None;
                }
                version_pair::mismatch(
                    version_pair::installed_client_version().as_deref(),
                    broker_version.as_deref(),
                )
            },
        );
    if let Some(message) = version_error {
        eprintln!("sudo-secretspec: {message}");
        std::process::exit(2);
    }
    let (config, _) = sudo_secretspec_cli::config::installed_pool(selector).unwrap_or_else(|e| {
        eprintln!("sudo-secretspec: {e}");
        std::process::exit(2);
    });
    let mut cmd = if noninteractive {
        let mut cmd = Command::new(SUDO);
        cmd.arg("-n");
        cmd
    } else {
        authenticated_sudo()
    };
    cmd.arg("-u").arg(config.service_user);
    cmd.arg(BROKER_PATH).arg("__broker").arg(verb);
    if let Some(pool) = selector.filter(|&name| name != "default") {
        cmd.arg("--pool").arg(pool);
    }
    cmd.args(version_pair::request_version_arguments());
    cmd
}

/// `add` is `lifecycle` plus the declaration's description.
///
/// Kept separate rather than widening `lifecycle` with an `Option`: `add` is
/// the only operation that carries one, and threading a `None` through every
/// other call site is how `add` came to be a silent alias for `set`.
fn lifecycle_add(
    selector: Option<&str>,
    name: &str,
    description: &str,
    optional: bool,
    required: bool,
    reason: &str,
) {
    if description.trim().is_empty() {
        eprintln!("sudo-secretspec: --description cannot be empty");
        std::process::exit(2);
    }
    let mut command = pool_command(selector, "source-add", true);
    command
        .arg("--client")
        .arg(detect_client())
        .arg("--reason-sha256")
        .arg(reason_digest_or_exit(reason))
        .arg("--name")
        .arg(name)
        .arg("--description")
        .arg(description);
    if optional {
        command.arg("--optional");
    }
    if required {
        command.arg("--required");
    }
    let (status, broker_stderr) = run_broker(&mut command).unwrap_or_else(|e| {
        eprintln!("cannot invoke broker: {e}");
        std::process::exit(2);
    });
    if !status.success() {
        exit_from_broker(status.code().unwrap_or(UNKNOWN_OUTCOME), &broker_stderr);
    }
}

fn audit_verify(selector: Option<&str>) {
    let mut command = pool_command(selector, "audit-verify", true);
    let (status, broker_stderr) = run_broker(&mut command).unwrap_or_else(|e| {
        eprintln!("cannot invoke broker: {e}");
        std::process::exit(2);
    });
    if !status.success() {
        exit_from_broker(status.code().unwrap_or(UNKNOWN_OUTCOME), &broker_stderr);
    }
}

fn parse_slot_mappings(
    raw: &[String],
) -> Result<std::collections::BTreeMap<uuid::Uuid, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    for entry in raw {
        let Some((uuid_str, secret_name)) = entry.split_once('=') else {
            return Err(format!(
                "invalid --slot '{entry}': expected '<UUID>=<SECRET_NAME>'"
            ));
        };
        let slot_id = uuid::Uuid::parse_str(uuid_str)
            .map_err(|_| format!("invalid slot UUID in --slot '{entry}'"))?;
        if secret_name.trim().is_empty() || secret_name != secret_name.trim() {
            return Err(format!("invalid secret name in --slot '{entry}'"));
        }
        if map.insert(slot_id, secret_name.to_owned()).is_some() {
            return Err(format!("duplicate slot UUID '{slot_id}'"));
        }
    }
    Ok(map)
}

fn run_replication(selector: Option<&str>, command: ReplicationCmd) {
    use sudo_secretspec_cli::audit::ClientFamily;
    use sudo_secretspec_cli::vault_replication::enrollment::Enrollment;
    use sudo_secretspec_cli::vault_replication::runtime::{self, ReplicaConfig, ReplicaRole};

    match command {
        ReplicationCmd::Keygen { kind, output } => {
            let res = match kind {
                ReplicationKeyKind::Root | ReplicationKeyKind::Writer => {
                    runtime::generate_ed25519_key_file(&output)
                }
                ReplicationKeyKind::Recipient => runtime::generate_recipient_key_file(&output),
            };
            match res {
                Ok(public) => {
                    let label = match kind {
                        ReplicationKeyKind::Root => "root_verifying_key",
                        ReplicationKeyKind::Writer => "writer_pubkey",
                        ReplicationKeyKind::Recipient => "recipient",
                    };
                    println!("key_file: {}", output.display());
                    println!("{label}: {public}");
                }
                Err(e) => {
                    eprintln!("replication keygen failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        ReplicationCmd::SignEnrollment {
            root_key,
            group,
            epoch,
            previous,
            writer_pubkey,
            recipients,
            slots,
            output,
        } => {
            let prev = match previous {
                Some(hex) => match runtime::decode_hex_32(&hex, "previous") {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        eprintln!("replication sign-enrollment failed: {e}");
                        std::process::exit(2);
                    }
                },
                None => [0u8; 32],
            };
            let writer = match runtime::decode_hex_32(&writer_pubkey, "writer_pubkey") {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("replication sign-enrollment failed: {e}");
                    std::process::exit(2);
                }
            };
            let enrollment = Enrollment {
                group,
                epoch,
                previous: prev,
                writer,
                recipients,
                slots,
            };
            match runtime::sign_enrollment_file(&root_key, &enrollment, &output) {
                Ok(digest) => {
                    println!("enrollment_file: {}", output.display());
                    println!("enrollment_digest: {digest}");
                }
                Err(e) => {
                    eprintln!("replication sign-enrollment failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        ReplicationCmd::Status => {
            if unsafe { libc::geteuid() } != 0 {
                let mut cmd = authenticated_sudo();
                cmd.arg(self_exe());
                if let Some(pool) = selector {
                    cmd.arg("--pool").arg(pool);
                }
                cmd.args(["replication", "status"]);
                match cmd.status() {
                    Ok(s) if s.success() => return,
                    Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                    Err(e) => {
                        eprintln!("cannot elevate replication status: {e}");
                        std::process::exit(2);
                    }
                }
            }
            let installed = match runtime::resolve_installed_vault(selector) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("replication status denied: {e}");
                    std::process::exit(2);
                }
            };
            match runtime::status_vault(
                &installed.cfg.vault,
                &installed.cfg.profile,
                Some(installed.service_uid),
                Some(&installed.share_root),
            ) {
                Ok(report) => {
                    println!("vault: {}", report.vault.display());
                    println!("configured: {}", report.configured);
                    if let Some(role) = report.role {
                        println!("role: {}", role.as_str());
                    }
                    if let Some(group) = report.group {
                        println!("group: {group}");
                    }
                    if let Some(epoch) = report.epoch {
                        println!("epoch: {epoch}");
                    }
                    if let Some(digest) = report.enrollment_digest {
                        println!("enrollment_digest: {digest}");
                    }
                    if report.configured {
                        println!("enrolled_slots: {}", report.enrolled_slots);
                        println!("sequence: {}", report.sequence);
                        match report.pending_audit {
                            Some(tx) => println!("pending_audit: {tx}"),
                            None => println!("pending_audit: none"),
                        }
                    }
                }
                Err(e) => {
                    eprintln!("replication status failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        ReplicationCmd::Enroll {
            role,
            group,
            root_pubkey,
            enrollment_digest,
            enrollment,
            slots,
            writer_key,
            recipient_key,
            stdin_payload,
        } => {
            use zeroize::Zeroizing;

            let slot_map = match parse_slot_mappings(&slots) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("sudo-secretspec: {e}");
                    std::process::exit(2);
                }
            };
            if unsafe { libc::geteuid() } != 0 {
                if stdin_payload {
                    eprintln!("sudo-secretspec: --stdin-payload is internal to root elevation");
                    std::process::exit(2);
                }
                let enrollment_path = enrollment.as_ref().expect("required by clap");
                let enrollment_bytes = match runtime::read_bounded_input_file(
                    enrollment_path,
                    None,
                    false,
                    runtime::MAX_ENROLLMENT_BYTES,
                    "enrollment file",
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("replication enroll failed: {e}");
                        std::process::exit(2);
                    }
                };
                let (key_tag, key_bytes): (u8, Zeroizing<Vec<u8>>) = match (
                    &writer_key,
                    &recipient_key,
                ) {
                    (Some(p), None) => match runtime::read_bounded_input_file(
                        p,
                        None,
                        true,
                        runtime::MAX_KEY_BYTES,
                        "writer key",
                    ) {
                        Ok(b) => (1u8, b),
                        Err(e) => {
                            eprintln!("replication enroll failed: {e}");
                            std::process::exit(2);
                        }
                    },
                    (None, Some(p)) => match runtime::read_bounded_input_file(
                        p,
                        None,
                        true,
                        runtime::MAX_KEY_BYTES,
                        "recipient key",
                    ) {
                        Ok(b) => (2u8, b),
                        Err(e) => {
                            eprintln!("replication enroll failed: {e}");
                            std::process::exit(2);
                        }
                    },
                    (Some(_), Some(_)) => {
                        eprintln!(
                            "replication enroll failed: pass only one of --writer-key or --recipient-key"
                        );
                        std::process::exit(2);
                    }
                    (None, None) => (0u8, Zeroizing::new(Vec::new())),
                };

                // Pass validated enrollment and key material over stdin so root
                // never traverses caller-supplied paths.
                let mut cmd = authenticated_sudo();
                cmd.arg(self_exe());
                if let Some(pool) = selector {
                    cmd.arg("--pool").arg(pool);
                }
                cmd.args(["replication", "enroll", "--role"])
                    .arg(match role {
                        ReplicationRoleArg::Writer => "writer",
                        ReplicationRoleArg::Follower => "follower",
                    })
                    .arg("--group")
                    .arg(group.to_string())
                    .arg("--root-pubkey")
                    .arg(&root_pubkey)
                    .arg("--enrollment-digest")
                    .arg(&enrollment_digest)
                    .arg("--stdin-payload");
                for s in &slots {
                    cmd.arg("--slot").arg(s);
                }
                cmd.stdin(Stdio::piped());
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("cannot elevate replication enroll: {e}");
                        std::process::exit(2);
                    }
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let write_res = (|| -> io::Result<()> {
                        stdin.write_all(&(enrollment_bytes.len() as u32).to_be_bytes())?;
                        stdin.write_all(&enrollment_bytes)?;
                        stdin.write_all(&[key_tag])?;
                        stdin.write_all(&(key_bytes.len() as u32).to_be_bytes())?;
                        stdin.write_all(&key_bytes)?;
                        stdin.flush()?;
                        Ok(())
                    })();
                    drop(stdin);
                    if let Err(e) = write_res {
                        let _ = child.wait();
                        eprintln!("replication enroll failed writing elevated payload: {e}");
                        std::process::exit(2);
                    }
                }
                match child.wait() {
                    Ok(s) if s.success() => return,
                    Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                    Err(e) => {
                        eprintln!("cannot wait for replication enroll: {e}");
                        std::process::exit(2);
                    }
                }
            }

            let installed = match runtime::resolve_installed_vault(selector) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("replication enroll denied: {e}");
                    std::process::exit(2);
                }
            };

            let (enrollment_bytes, writer_bytes, recipient_bytes): (
                Zeroizing<Vec<u8>>,
                Option<Zeroizing<Vec<u8>>>,
                Option<Zeroizing<Vec<u8>>>,
            ) = if stdin_payload {
                let read_res = (|| -> Result<_, String> {
                    let mut stdin = io::stdin().lock();
                    let mut len_buf = [0u8; 4];
                    stdin
                        .read_exact(&mut len_buf)
                        .map_err(|e| format!("cannot read enrollment length: {e}"))?;
                    let env_len = u32::from_be_bytes(len_buf) as u64;
                    if env_len == 0 || env_len > runtime::MAX_ENROLLMENT_BYTES {
                        return Err("enrollment payload exceeds bound".into());
                    }
                    let mut env_buf = Zeroizing::new(vec![0u8; env_len as usize]);
                    stdin
                        .read_exact(&mut env_buf)
                        .map_err(|e| format!("cannot read enrollment payload: {e}"))?;
                    let mut tag = [0u8; 1];
                    stdin
                        .read_exact(&mut tag)
                        .map_err(|e| format!("cannot read key tag: {e}"))?;
                    stdin
                        .read_exact(&mut len_buf)
                        .map_err(|e| format!("cannot read key length: {e}"))?;
                    let key_len = u32::from_be_bytes(len_buf) as u64;
                    if key_len > runtime::MAX_KEY_BYTES {
                        return Err("key payload exceeds bound".into());
                    }
                    let mut key_buf = Zeroizing::new(vec![0u8; key_len as usize]);
                    if key_len > 0 {
                        stdin
                            .read_exact(&mut key_buf)
                            .map_err(|e| format!("cannot read key payload: {e}"))?;
                    }
                    let (w, r) = match tag[0] {
                        0 => (None, None),
                        1 => (Some(key_buf), None),
                        2 => (None, Some(key_buf)),
                        _ => return Err("invalid key tag in stdin payload".into()),
                    };
                    Ok((env_buf, w, r))
                })();
                match read_res {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("replication enroll failed: {e}");
                        std::process::exit(2);
                    }
                }
            } else {
                // Direct root execution: enforce absolute clean paths and
                // bounded O_NOFOLLOW regular-file reads with 0600 on keys.
                let enrollment_path = enrollment.as_ref().expect("required by clap");
                if let Err(e) =
                    runtime::validate_absolute_clean_path(enrollment_path, "--enrollment")
                {
                    eprintln!("replication enroll failed: {e}");
                    std::process::exit(2);
                }
                let env_buf = match runtime::read_bounded_input_file(
                    enrollment_path,
                    None,
                    false,
                    runtime::MAX_ENROLLMENT_BYTES,
                    "enrollment file",
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("replication enroll failed: {e}");
                        std::process::exit(2);
                    }
                };
                let w_buf = match writer_key {
                    Some(ref p) => {
                        if let Err(e) = runtime::validate_absolute_clean_path(p, "--writer-key") {
                            eprintln!("replication enroll failed: {e}");
                            std::process::exit(2);
                        }
                        match runtime::read_bounded_input_file(
                            p,
                            Some(0),
                            true,
                            runtime::MAX_KEY_BYTES,
                            "writer key",
                        ) {
                            Ok(b) => Some(b),
                            Err(e) => {
                                eprintln!("replication enroll failed: {e}");
                                std::process::exit(2);
                            }
                        }
                    }
                    None => None,
                };
                let r_buf = match recipient_key {
                    Some(ref p) => {
                        if let Err(e) = runtime::validate_absolute_clean_path(p, "--recipient-key")
                        {
                            eprintln!("replication enroll failed: {e}");
                            std::process::exit(2);
                        }
                        match runtime::read_bounded_input_file(
                            p,
                            Some(0),
                            true,
                            runtime::MAX_KEY_BYTES,
                            "recipient key",
                        ) {
                            Ok(b) => Some(b),
                            Err(e) => {
                                eprintln!("replication enroll failed: {e}");
                                std::process::exit(2);
                            }
                        }
                    }
                    None => None,
                };
                (env_buf, w_buf, r_buf)
            };

            let replica_cfg = ReplicaConfig {
                role: match role {
                    ReplicationRoleArg::Writer => ReplicaRole::Writer,
                    ReplicationRoleArg::Follower => ReplicaRole::Follower,
                },
                group,
                root_verifying_key: root_pubkey,
                enrollment_digest,
                slots: slot_map,
            };
            match runtime::enroll_vault(
                &installed.cfg.vault,
                &installed.cfg.profile,
                Some(installed.service_uid),
                Some(installed.service_gid),
                Some(&installed.share_root),
                &replica_cfg,
                &enrollment_bytes,
                writer_bytes.as_deref().map(Vec::as_slice),
                recipient_bytes.as_deref().map(Vec::as_slice),
            ) {
                Ok(report) => {
                    println!("enrolled: {}", report.vault.display());
                    println!("role: {}", report.role.unwrap().as_str());
                    println!("group: {}", report.group.unwrap());
                    println!("epoch: {}", report.epoch.unwrap());
                    println!("enrolled_slots: {}", report.enrolled_slots);
                }
                Err(e) => {
                    eprintln!("replication enroll failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        ReplicationCmd::Capture {
            relay,
            reason,
            reason_sha256,
            client,
            pipe_relay,
        } => {
            use sudo_secretspec_cli::vault_replication::relay::Published;

            let reason_hash = match (reason, reason_sha256) {
                (Some(r), None) => reason_digest_or_exit(&r),
                (None, Some(h)) => h,
                _ => {
                    eprintln!("sudo-secretspec: capture requires --reason");
                    std::process::exit(2);
                }
            };
            let client_label = client.unwrap_or_else(|| detect_client().to_owned());
            if unsafe { libc::geteuid() } != 0 {
                if pipe_relay {
                    eprintln!("sudo-secretspec: --pipe-relay is internal to root elevation");
                    std::process::exit(2);
                }
                let relay_dir = relay.as_ref().expect("required by clap");
                // Fail fast on missing/symlinked --relay BEFORE sudo elevation
                // so a typo never mutates the vault or advances the sequence.
                if let Err(e) = runtime::precheck_relay_dir(relay_dir) {
                    eprintln!("replication capture relay precheck failed: {e}");
                    std::process::exit(2);
                }
                let mut cmd = authenticated_sudo();
                cmd.arg(self_exe());
                if let Some(pool) = selector {
                    cmd.arg("--pool").arg(pool);
                }
                cmd.args(["replication", "capture", "--pipe-relay"])
                    .arg("--reason-sha256")
                    .arg(&reason_hash)
                    .arg("--client")
                    .arg(&client_label);
                cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("cannot elevate replication capture: {e}");
                        std::process::exit(2);
                    }
                };
                let mut child_stdout = child.stdout.take().expect("piped stdout");
                let mut child_stdin = child.stdin.take().expect("piped stdin");

                // 1. Read 56-byte header `[digest: 32B][new_seq: u64 BE][tx: 16B]`.
                let mut hdr = [0u8; 56];
                if let Err(e) = child_stdout.read_exact(&mut hdr) {
                    drop(child_stdin);
                    match child.wait() {
                        Ok(s) if !s.success() => std::process::exit(s.code().unwrap_or(1)),
                        _ => {
                            eprintln!("replication capture failed reading header: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                let digest: [u8; 32] = hdr[0..32].try_into().unwrap();
                let new_seq = u64::from_be_bytes(hdr[32..40].try_into().unwrap());
                let tx = match uuid::Uuid::from_slice(&hdr[40..56]) {
                    Ok(id) => id,
                    Err(_) => {
                        drop(child_stdin);
                        let _ = child.wait();
                        eprintln!("replication capture failed: invalid transaction UUID");
                        std::process::exit(2);
                    }
                };

                // 2. Unprivileged relay check: find earliest missing sequence
                //    in `..=new_seq` (O(1) steady state; heals prior publish gaps).
                let from_seq =
                    match runtime::first_missing_relay_sequence(relay_dir, digest, new_seq) {
                        Ok(seq) => seq,
                        Err(e) => {
                            drop(child_stdin);
                            let _ = child.wait();
                            eprintln!("replication capture relay check failed: {e}");
                            std::process::exit(2);
                        }
                    };

                // 3. Request `from_seq..=new_seq` from root child over stdin.
                if let Err(e) = child_stdin
                    .write_all(&from_seq.to_be_bytes())
                    .and_then(|()| child_stdin.flush())
                {
                    drop(child_stdin);
                    let _ = child.wait();
                    eprintln!("replication capture failed sending sequence range: {e}");
                    std::process::exit(2);
                }
                drop(child_stdin);

                // 4. Read framed confirmed envelopes from child stdout.
                let envelopes = (|| -> Result<Vec<(u64, Vec<u8>)>, String> {
                    let mut count_buf = [0u8; 4];
                    child_stdout
                        .read_exact(&mut count_buf)
                        .map_err(|e| format!("cannot read envelope count: {e}"))?;
                    let count = u32::from_be_bytes(count_buf) as usize;
                    if count == 0 || count > runtime::MAX_SYNC_BATCH {
                        return Err("invalid capture envelope count".into());
                    }
                    let mut list = Vec::with_capacity(count);
                    for _ in 0..count {
                        let mut seq_buf = [0u8; 8];
                        let mut len_buf = [0u8; 4];
                        child_stdout
                            .read_exact(&mut seq_buf)
                            .map_err(|e| format!("cannot read envelope seq: {e}"))?;
                        child_stdout
                            .read_exact(&mut len_buf)
                            .map_err(|e| format!("cannot read envelope len: {e}"))?;
                        let seq = u64::from_be_bytes(seq_buf);
                        let len = runtime::read_wire_envelope_len(u32::from_be_bytes(len_buf))
                            .map_err(|e| e.to_string())?;
                        let mut buf = vec![0u8; len];
                        child_stdout
                            .read_exact(&mut buf)
                            .map_err(|e| format!("cannot read envelope bytes: {e}"))?;
                        list.push((seq, buf));
                    }
                    Ok(list)
                })();
                match child.wait() {
                    Ok(s) if s.success() => {}
                    Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                    Err(e) => {
                        eprintln!("cannot wait for replication capture: {e}");
                        std::process::exit(2);
                    }
                }
                let envelopes = match envelopes {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("replication capture failed: {e}");
                        std::process::exit(2);
                    }
                };

                // 5. Publish all returned envelopes to --relay UNPRIVILEGED.
                let mut published_new = 0usize;
                let mut published_existing = 0usize;
                for (seq, bytes) in envelopes {
                    match runtime::publish_envelope_to_relay(relay_dir, digest, seq, &bytes) {
                        Ok(Published::Added) => published_new += 1,
                        Ok(Published::AlreadyPresent) => published_existing += 1,
                        Err(e) => {
                            eprintln!(
                                "replication capture relay publish failed at sequence {seq}: {e}"
                            );
                            std::process::exit(2);
                        }
                    }
                }
                println!("sequence: {new_seq}");
                println!("published_new: {published_new}");
                println!("published_existing: {published_existing}");
                println!("transaction: {tx}");
                return;
            }

            if !pipe_relay {
                eprintln!(
                    "sudo-secretspec: run `replication capture --relay <DIR>` as the unprivileged operator so relay I/O never executes as root"
                );
                std::process::exit(2);
            }
            let installed = match runtime::resolve_installed_vault(selector) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("replication capture denied: {e}");
                    std::process::exit(2);
                }
            };
            let actor = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
            let family = ClientFamily::from_label(&client_label).unwrap_or(ClientFamily::Unknown);
            let captured = match runtime::capture_vault_only(
                &installed.cfg.vault,
                &installed.cfg.profile,
                Some(installed.service_uid),
                Some(installed.service_gid),
                Some(&installed.share_root),
                &actor,
                family,
                &reason_hash,
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("replication capture failed: {e}");
                    std::process::exit(2);
                }
            };
            {
                let mut stdout = io::stdout().lock();
                if let Err(e) = stdout
                    .write_all(&captured.enrollment_digest)
                    .and_then(|()| stdout.write_all(&captured.sequence.to_be_bytes()))
                    .and_then(|()| stdout.write_all(captured.transaction.as_bytes()))
                    .and_then(|()| stdout.flush())
                {
                    eprintln!("replication capture failed emitting header: {e}");
                    std::process::exit(2);
                }
            }
            let mut from_buf = [0u8; 8];
            if let Err(e) = io::stdin().lock().read_exact(&mut from_buf) {
                eprintln!("replication capture failed reading requested start sequence: {e}");
                std::process::exit(2);
            }
            let from_seq = u64::from_be_bytes(from_buf);
            let to_emit = if from_seq == captured.sequence {
                vec![(captured.sequence, captured.sealed_bytes)]
            } else {
                match runtime::read_confirmed_outbox_range(
                    &installed.cfg.vault,
                    &installed.cfg.profile,
                    Some(installed.service_uid),
                    Some(&installed.share_root),
                    from_seq,
                    captured.sequence,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("replication capture failed reading confirmed outbox: {e}");
                        std::process::exit(2);
                    }
                }
            };
            let mut stdout = io::stdout().lock();
            let write_res = (|| -> io::Result<()> {
                stdout.write_all(&(to_emit.len() as u32).to_be_bytes())?;
                for (seq, bytes) in to_emit {
                    stdout.write_all(&seq.to_be_bytes())?;
                    stdout.write_all(&(bytes.len() as u32).to_be_bytes())?;
                    stdout.write_all(&bytes)?;
                }
                stdout.flush()?;
                Ok(())
            })();
            if let Err(e) = write_res {
                eprintln!("replication capture failed emitting envelopes: {e}");
                std::process::exit(2);
            }
        }
        ReplicationCmd::Sync {
            relay,
            reason,
            reason_sha256,
            client,
            pipe_relay,
        } => {
            let reason_hash = match (reason, reason_sha256) {
                (Some(r), None) => reason_digest_or_exit(&r),
                (None, Some(h)) => h,
                _ => {
                    eprintln!("sudo-secretspec: sync requires --reason");
                    std::process::exit(2);
                }
            };
            let client_label = client.unwrap_or_else(|| detect_client().to_owned());
            if unsafe { libc::geteuid() } != 0 {
                if pipe_relay {
                    eprintln!("sudo-secretspec: --pipe-relay is internal to root elevation");
                    std::process::exit(2);
                }
                let relay_dir = relay.as_ref().expect("required by clap");
                if let Err(e) = runtime::precheck_relay_dir(relay_dir) {
                    eprintln!("replication sync relay precheck failed: {e}");
                    std::process::exit(2);
                }
                let mut cmd = authenticated_sudo();
                cmd.arg(self_exe());
                if let Some(pool) = selector {
                    cmd.arg("--pool").arg(pool);
                }
                cmd.args(["replication", "sync", "--pipe-relay"])
                    .arg("--reason-sha256")
                    .arg(&reason_hash)
                    .arg("--client")
                    .arg(&client_label);
                cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("cannot elevate replication sync: {e}");
                        std::process::exit(2);
                    }
                };
                let mut child_stdout = child.stdout.take().expect("piped stdout");
                let mut child_stdin = child.stdin.take().expect("piped stdin");

                // 1. Read 40-byte cursor `[digest: 32B][start_sequence: u64 BE]`
                //    emitted by root after releasing the vault lock.
                let mut cursor_buf = [0u8; 40];
                if let Err(e) = child_stdout.read_exact(&mut cursor_buf) {
                    drop(child_stdin);
                    match child.wait() {
                        Ok(s) if !s.success() => std::process::exit(s.code().unwrap_or(1)),
                        _ => {
                            eprintln!("replication sync failed reading cursor: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                let cursor = runtime::SyncCursor {
                    enrollment_digest: cursor_buf[0..32].try_into().unwrap(),
                    start_sequence: u64::from_be_bytes(cursor_buf[32..40].try_into().unwrap()),
                };

                // 2. Fetch envelopes from --relay as the UNPRIVILEGED operator.
                let envelopes = match runtime::fetch_envelopes_from_relay(relay_dir, &cursor) {
                    Ok(v) => v,
                    Err(e) => {
                        drop(child_stdin);
                        let _ = child.wait();
                        eprintln!("replication sync relay fetch failed: {e}");
                        std::process::exit(2);
                    }
                };

                // 3. Stream fetched opaque envelopes to root child stdin.
                let send_res = (|| -> io::Result<()> {
                    child_stdin.write_all(&(envelopes.len() as u32).to_be_bytes())?;
                    for env in &envelopes {
                        child_stdin.write_all(&(env.len() as u32).to_be_bytes())?;
                        child_stdin.write_all(env)?;
                    }
                    child_stdin.flush()?;
                    Ok(())
                })();
                drop(child_stdin);
                if let Err(e) = send_res {
                    let _ = child.wait();
                    eprintln!("replication sync failed streaming envelopes: {e}");
                    std::process::exit(2);
                }

                // 4. Forward final report text from child stdout and exit status.
                let mut summary = String::new();
                let _ = child_stdout.read_to_string(&mut summary);
                match child.wait() {
                    Ok(s) if s.success() => {
                        print!("{summary}");
                        return;
                    }
                    Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                    Err(e) => {
                        eprintln!("cannot wait for replication sync: {e}");
                        std::process::exit(2);
                    }
                }
            }

            if !pipe_relay {
                eprintln!(
                    "sudo-secretspec: run `replication sync --relay <DIR>` as the unprivileged operator so relay I/O never executes as root"
                );
                std::process::exit(2);
            }
            let installed = match runtime::resolve_installed_vault(selector) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("replication sync denied: {e}");
                    std::process::exit(2);
                }
            };
            let cursor = match runtime::prepare_sync_cursor(
                &installed.cfg.vault,
                &installed.cfg.profile,
                Some(installed.service_uid),
                Some(&installed.share_root),
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("replication sync failed: {e}");
                    std::process::exit(2);
                }
            };
            {
                let mut stdout = io::stdout().lock();
                if let Err(e) = stdout
                    .write_all(&cursor.enrollment_digest)
                    .and_then(|()| stdout.write_all(&cursor.start_sequence.to_be_bytes()))
                    .and_then(|()| stdout.flush())
                {
                    eprintln!("replication sync failed writing cursor: {e}");
                    std::process::exit(2);
                }
            }

            let envelopes = (|| -> Result<Vec<Vec<u8>>, String> {
                let mut stdin = io::stdin().lock();
                let mut count_buf = [0u8; 4];
                stdin
                    .read_exact(&mut count_buf)
                    .map_err(|e| format!("cannot read envelope count: {e}"))?;
                let count = u32::from_be_bytes(count_buf) as usize;
                if count > runtime::MAX_SYNC_BATCH {
                    return Err("envelope batch exceeds maximum sync limit".into());
                }
                let mut list = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut len_buf = [0u8; 4];
                    stdin
                        .read_exact(&mut len_buf)
                        .map_err(|e| format!("cannot read envelope length: {e}"))?;
                    let len = runtime::read_wire_envelope_len(u32::from_be_bytes(len_buf))
                        .map_err(|e| e.to_string())?;
                    let mut buf = vec![0u8; len];
                    stdin
                        .read_exact(&mut buf)
                        .map_err(|e| format!("cannot read envelope bytes: {e}"))?;
                    list.push(buf);
                }
                Ok(list)
            })();
            let envelopes = match envelopes {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("replication sync failed: {e}");
                    std::process::exit(2);
                }
            };

            let actor = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
            let family = ClientFamily::from_label(&client_label).unwrap_or(ClientFamily::Unknown);
            match runtime::apply_envelopes_to_vault(
                &installed.cfg.vault,
                &installed.cfg.profile,
                Some(installed.service_uid),
                Some(installed.service_gid),
                Some(&installed.share_root),
                cursor.start_sequence,
                &envelopes,
                &actor,
                family,
                &reason_hash,
            ) {
                Ok(report) => {
                    println!("vault: {}", report.vault.display());
                    println!("start_sequence: {}", report.start_sequence);
                    println!("end_sequence: {}", report.end_sequence);
                    println!("applied: {}", report.applied);
                    println!("replayed: {}", report.replayed);
                }
                Err(e) => {
                    eprintln!("replication sync failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        ReplicationCmd::Reconcile => {
            if unsafe { libc::geteuid() } != 0 {
                let mut cmd = authenticated_sudo();
                cmd.arg(self_exe());
                if let Some(pool) = selector {
                    cmd.arg("--pool").arg(pool);
                }
                cmd.args(["replication", "reconcile"]);
                match cmd.status() {
                    Ok(s) if s.success() => return,
                    Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                    Err(e) => {
                        eprintln!("cannot elevate replication reconcile: {e}");
                        std::process::exit(2);
                    }
                }
            }
            let installed = match runtime::resolve_installed_vault(selector) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("replication reconcile denied: {e}");
                    std::process::exit(2);
                }
            };
            match runtime::reconcile_vault(
                &installed.cfg.vault,
                &installed.cfg.profile,
                Some(installed.service_uid),
                Some(&installed.share_root),
            ) {
                Ok(report) => {
                    println!("vault: {}", report.vault.display());
                    println!("reconciled: {}", report.reconciled);
                    if let Some(tx) = report.transaction {
                        println!("transaction: {tx}");
                    }
                    if let Some(op) = report.operation {
                        println!("operation: {op}");
                    }
                }
                Err(e) => {
                    eprintln!("replication reconcile failed: {e}");
                    std::process::exit(2);
                }
            }
        }
    }
}

fn run_audit_rotate(
    selector: Option<&str>,
    discard: bool,
    archive_dir: Option<PathBuf>,
    yes: bool,
) {
    use sudo_secretspec_cli::audit_rotate::{self, RotateOptions};

    if let Some(dir) = archive_dir.as_deref()
        && let Err(e) = audit_rotate::validate_archive_dir_syntax(dir)
    {
        eprintln!("sudo-secretspec: {e}");
        std::process::exit(2);
    }

    if !yes {
        if !is_tty() {
            eprintln!(
                "sudo-secretspec: audit-rotate requires an interactive terminal or --yes to confirm"
            );
            std::process::exit(2);
        }
        let prompt = if discard {
            "Discard the current audit ledger and start a fresh empty chain? Secrets are untouched."
        } else {
            "Rotate the current audit ledger into a root-only archive and start a fresh empty chain? Secrets are untouched."
        };
        if !prompt_yes_no(prompt, false) {
            eprintln!("audit-rotate aborted");
            std::process::exit(2);
        }
    }

    if unsafe { libc::geteuid() } != 0 {
        let mut cmd = authenticated_sudo();
        cmd.arg(self_exe());
        if let Some(pool) = selector {
            cmd.arg("--pool").arg(pool);
        }
        cmd.arg("audit-rotate").arg("--yes");
        if discard {
            cmd.arg("--discard");
        }
        if let Some(dir) = &archive_dir {
            cmd.arg("--archive-dir").arg(dir);
        }
        match cmd.status() {
            Ok(s) if s.success() => return,
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("cannot elevate audit-rotate: {e}");
                std::process::exit(2);
            }
        }
    }

    let report = match audit_rotate::run_installed(
        selector,
        &RotateOptions {
            discard,
            archive_dir,
        },
    ) {
        Ok(report) => report,
        Err(audit_rotate::RotateError::PostSwapFailure(msg)) => {
            eprintln!("audit-rotate: live ledger was replaced, but post-rotation failed: {msg}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("audit-rotate denied: {e}");
            std::process::exit(2);
        }
    };

    println!("audit-rotate: vault {}", report.vault.display());
    match &report.archive_dir {
        Some(dir) => println!("archived: {}", dir.display()),
        None => println!("archived: discarded (--discard)"),
    }
    println!(
        "rotated: {} ({} inflight marker(s))",
        report.rotated_files.join(", "),
        report.rotated_inflight_markers
    );
    println!("new_tip: {}", report.new_tip);
    if !report.protected_files_verified.is_empty() {
        println!(
            "protected_unchanged: {}",
            report.protected_files_verified.join(", ")
        );
    }
    println!(
        "next: verify with `sudo-secretspec audit-verify`, `sudo-secretspec doctor`, and (if backups are configured) `sudo-secretspec backup run`"
    );
}

fn source_command(selector: Option<&str>, op: &str, name: &str, reason: &str) -> Command {
    let mut cmd = pool_command(selector, &format!("source-{op}"), true);
    cmd.arg("--client")
        .arg(detect_client())
        .arg("--reason-sha256")
        .arg(reason_digest_or_exit(reason));
    if !name.is_empty() {
        cmd.arg("--name").arg(name);
    }
    cmd
}

fn lifecycle(selector: Option<&str>, op: &str, name: &str, reason: &str) {
    let mut cmd = source_command(selector, op, name, reason);
    // Stdout stays inherited, not captured: `get` streams the secret value
    // straight to the caller's stdout, and a copy here would sit in this process.
    let (status, broker_stderr) = run_broker(&mut cmd).unwrap_or_else(|e| {
        eprintln!("cannot invoke broker: {e}");
        std::process::exit(2);
    });
    if !status.success() {
        exit_from_broker(status.code().unwrap_or(UNKNOWN_OUTCOME), &broker_stderr);
    }
}

/// Which broker verb a restore request must use.
///
/// `source-restore-force` is also the auth-gated verb for `--all`, not just
/// `--force`: the sudoers grant for plain `source-restore` (in
/// `install::sudoers_text`) ends in a wildcard, which matches a `--all`
/// invocation just as well as a named one. Routing `--all` through the plain
/// verb would make that NOPASSWD grant, not the `-n`/interactive split below,
/// the real authorization gate -- silently permitting an unattended
/// whole-vault restore. Named and tested on its own rather than inlined,
/// since this exact confusion is what finding 1 of the 2026-08-18 review was.
fn restore_verb(force: bool, all: bool) -> &'static str {
    if force || all {
        "source-restore-force"
    } else {
        "source-restore"
    }
}

fn lifecycle_restore(
    selector: Option<&str>,
    name: Option<String>,
    to: &str,
    force: bool,
    all: bool,
    reason: &str,
) {
    let mut cmd = pool_command(selector, restore_verb(force, all), !force && !all);
    cmd.arg("--client")
        .arg(detect_client())
        .arg("--reason-sha256")
        .arg(reason_digest_or_exit(reason))
        .arg("--to")
        .arg(to);

    if let Some(n) = name {
        cmd.arg("--name").arg(n);
    }
    if force {
        cmd.arg("--force");
    }
    if all {
        cmd.arg("--all");
    }

    let (status, broker_stderr) = run_broker(&mut cmd).unwrap_or_else(|e| {
        eprintln!("cannot invoke broker: {e}");
        std::process::exit(2);
    });
    if !status.success() {
        exit_from_broker(status.code().unwrap_or(UNKNOWN_OUTCOME), &broker_stderr);
    }
}

fn lifecycle_destroy(selector: Option<&str>, name: &str, reason: &str) {
    let mut cmd = pool_command(selector, "source-destroy", false);
    cmd.arg("--client")
        .arg(detect_client())
        .arg("--reason-sha256")
        .arg(reason_digest_or_exit(reason))
        .arg("--name")
        .arg(name);

    let (status, broker_stderr) = run_broker(&mut cmd).unwrap_or_else(|e| {
        eprintln!("cannot invoke broker: {e}");
        std::process::exit(2);
    });
    if !status.success() {
        exit_from_broker(status.code().unwrap_or(UNKNOWN_OUTCOME), &broker_stderr);
    }
}

/// The client family this call is made on behalf of, recorded in the ledger so
/// an unfinished attempt names whoever launched it.
///
/// `SUDO_SECRETSPEC_CLIENT` names the family outright and wins: a launcher that
/// is not one of the session variables below (a wrapper, a timeout-killing
/// caller) sets it once and every call it makes is attributed. Only a known
/// label is honoured, because the label crosses to the root broker and a ledger
/// event with an unknown one cannot be read back by any build that lacks it.
fn detect_client() -> &'static str {
    detect_client_in(|key| std::env::var_os(key))
}

fn detect_client_in(get: impl Fn(&str) -> Option<OsString>) -> &'static str {
    if let Some(family) = get("SUDO_SECRETSPEC_CLIENT")
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(sudo_secretspec_cli::audit::ClientFamily::from_label)
    {
        return family.as_str();
    }
    for (key, family) in [
        ("HERMES_SESSION_ID", "hermes"),
        ("CLAUDE_SESSION_ID", "claude"),
        ("CODEX_THREAD_ID", "codex"),
        ("OPENCODE_SESSION_ID", "opencode"),
        ("CURSOR_SESSION_ID", "cursor"),
        ("AGY_SESSION_ID", "agy"),
    ] {
        if get(key).is_some() {
            return family;
        }
    }
    "unknown"
}

fn run_target(selector: Option<&str>, reason: &str, scope: Option<&str>, command: &[OsString]) {
    // `command` is already exactly the target argv: clap consumed the `--`
    // delimiter via `last = true`. Any further `--` belongs to the target
    // (`cargo test -- --nocapture`) and must be passed through untouched.
    let target = command;
    if target.is_empty() {
        eprintln!("run requires a command after --");
        std::process::exit(2);
    }

    let mut broker = pool_command(selector, "source-export", true);
    broker
        .arg("--client")
        .arg(detect_client())
        .arg("--reason-sha256")
        .arg(reason_digest_or_exit(reason))
        .arg("--command-basename")
        .arg(sudo_secretspec_cli::audit::command_basename(&target[0]));
    if let Some(scope) = scope {
        broker.arg("--scope").arg(scope);
    }
    let output = broker.output().unwrap_or_else(|e| {
        eprintln!("cannot invoke broker: {e}");
        std::process::exit(2);
    });

    if !output.status.success() {
        let broker_stderr = String::from_utf8_lossy(&output.stderr);
        eprint!("{broker_stderr}");
        exit_from_broker(output.status.code().unwrap_or(1), &broker_stderr);
    }

    let mut cmd = Command::new(&target[0]);
    cmd.args(&target[1..]);
    if apply_run_environment(&mut cmd, &output.stdout).is_err() {
        eprintln!("broker returned an invalid run environment");
        std::process::exit(2);
    }
    let err = cmd.exec();
    eprintln!("cannot exec target: {err}");
    std::process::exit(127);
}

fn apply_run_environment(cmd: &mut Command, output: &[u8]) -> Result<(), serde_json::Error> {
    let env: std::collections::BTreeMap<String, Option<String>> = serde_json::from_slice(output)?;
    // `vars_os`, not `vars`: the latter panics on a non-UTF-8 environment.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("SECRETSPEC_") {
            cmd.env_remove(&key);
        }
    }
    for (key, value) in env {
        if let Some(value) = value {
            cmd.env(key, value);
        } else {
            cmd.env_remove(key);
        }
    }
    Ok(())
}

/// Ask the package manager's staged copy of the boundary what version it is.
///
/// Runs only while unprivileged, and that restriction is the point: the
/// Homebrew prefix is routinely operator-writable, so this is a binary the
/// *operator* may execute but the root broker must not. `doctor` collects the
/// answer here and hands it across the elevation boundary as data.
///
/// A build that cannot be run, or whose output is not a single version word, is
/// simply not reported — this feeds an advisory, and guessing would be worse
/// than staying quiet.
fn probe_available_build(unprivileged: bool) -> Option<sudo_secretspec_cli::AvailableBuild> {
    if !unprivileged {
        return None;
    }
    sudo_secretspec_cli::media_candidates()
        .into_iter()
        .find_map(|path| {
            let out = Command::new(&path).arg("--version").output().ok()?;
            if !out.status.success() {
                return None;
            }
            // `clap` prints "<name> <version>"; take the last word.
            let version = String::from_utf8(out.stdout)
                .ok()?
                .split_whitespace()
                .next_back()?
                .to_string();
            if version.is_empty() {
                return None;
            }
            Some(sudo_secretspec_cli::AvailableBuild { path, version })
        })
}

/// Enforce the privilege boundary on the config the privileged `doctor` reads.
///
/// The installed config is read-only (`0444`) and owned by the service user
/// (`_sudo_secretspec`), not root. A root `doctor` that accepted a
/// caller-chosen `--config` would read whatever file the caller named with root
/// authority, so refuse anything that is not a plain regular file, not a
/// symlink, not group/world-writable, and owned by either root or the service
/// user whose uid the caller supplies. Every message here is a fixed string:
/// the failure must never echo the file's contents.
fn assert_privileged_config(path: &Path, service_uid: Option<u32>) -> Result<(), &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Err("config is missing or unreadable"),
    };
    if meta.file_type().is_symlink() {
        return Err("config is a symlink");
    }
    if !meta.file_type().is_file() {
        return Err("config is not a regular file");
    }
    let uid = meta.uid();
    let service_owned = service_uid == Some(uid);
    if uid != 0 && !service_owned {
        return Err("config is not root- or service-user-owned");
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err("config is group- or world-writable");
    }
    Ok(())
}

/// The executable `doctor` re-runs as root through `sudo`.
///
/// macOS grants NOPASSWD for `<broker> doctor`, so the broker path is used.
/// The ordinary-Linux policy deliberately grants nothing for `doctor`: it
/// runs the installed public client (the path `Defaults!<client>
/// timestamp_timeout=0` is bound to) under plain `sudo`, which asks for the
/// operator's password. A client that is not installed yet falls back to the
/// running binary, as `install` does.
fn doctor_elevation_target(host: platform::Host) -> PathBuf {
    match host {
        platform::Host::MacOs => privileged_broker(),
        platform::Host::NixOs | platform::Host::Linux => {
            let client = PathBuf::from(platform::client_path(host));
            if client.is_file() { client } else { self_exe() }
        }
    }
}

fn doctor(
    json: bool,
    config: Option<PathBuf>,
    caller_path: Option<OsString>,
    available_build: Option<sudo_secretspec_cli::AvailableBuild>,
) {
    require_imperative_installer("doctor");
    // `sudo` replaces PATH with the policy's secure_path, so the shadow check
    // has to be told what the caller's PATH was before elevating. Trust the
    // ambient value only while still unprivileged.
    let unprivileged = unsafe { libc::geteuid() } != 0;

    // A privileged `doctor` may only read the installed config. `--config` must
    // never reach root: the unprivileged client no longer forwards it, and a
    // direct `sudo … doctor --config <path>` is refused here unless the path is
    // the installed `CONFIG_PATH` itself. This closes the disclosure where a
    // NOPASSWD root `doctor` echoed an arbitrary file's contents.
    if !unprivileged && let Some(cfg) = &config {
        let is_default = match (Path::new(CONFIG_PATH).canonicalize(), cfg.canonicalize()) {
            (Ok(installed), Ok(given)) => installed == given,
            _ => false,
        };
        if !is_default {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": "config invalid"})
                );
            } else {
                eprintln!("doctor: refusing a non-default --config while privileged");
            }
            std::process::exit(1);
        }
    }

    let client_version = version_pair::installed_client_version();
    let broker_version = version_pair::installed_broker_version();
    if let Some(detail) =
        version_pair::mismatch(client_version.as_deref(), broker_version.as_deref())
    {
        let finding = sudo_secretspec_cli::Finding {
            code: "BOUNDARY_VERSION_MISMATCH".into(),
            detail,
            path: None,
            advisory: false,
        };
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false, "client_version": client_version,
                    "broker_version": broker_version, "findings": [finding],
                })
            );
        } else {
            print_finding("error", &finding);
        }
        std::process::exit(1);
    }

    let caller_path = caller_path.or_else(|| {
        if unprivileged {
            std::env::var_os("PATH")
        } else {
            None
        }
    });
    let available_build = available_build.or_else(|| probe_available_build(unprivileged));

    // Privileged checks (sudoers/vault) need root. macOS prefers the NOPASSWD
    // libexec broker; ordinary Linux has no `doctor` grant and prompts.
    if unprivileged {
        let host = platform::host();
        let target = doctor_elevation_target(host);
        let elevated = |with_hints: bool| {
            // `-n` is right only where a NOPASSWD grant exists; without one it
            // would turn the operator's password prompt into a refusal.
            let mut cmd = if host == platform::Host::MacOs {
                let mut cmd = Command::new(SUDO);
                cmd.arg("-n");
                cmd
            } else {
                authenticated_sudo()
            };
            cmd.arg(&target).arg("doctor");
            if json {
                cmd.arg("--json");
            }
            // `--config` is deliberately not forwarded: the privileged doctor
            // must only ever read the installed `CONFIG_PATH`. See the refusal
            // guard at the top of this function.
            if with_hints {
                if let Some(path) = &caller_path {
                    cmd.arg("--caller-path").arg(path);
                }
                if let Some(build) = &available_build {
                    cmd.arg("--available-path")
                        .arg(&build.path)
                        .arg("--available-version")
                        .arg(&build.version);
                }
            }
            cmd
        };

        // A client from a newer build can meet an older installed broker: brew
        // hands over a new bootstrap binary before `install` replaces the pair.
        // The older broker rejects these hidden flags with clap's usage exit, so
        // capture that attempt rather than letting a bare argument-parsing error
        // stand in for the health check. `doctor` itself exits 0 or 1, so a 2
        // from this path means the broker did not understand the request.
        //
        // All hints are passed and dropped together: retrying flag-by-flag would
        // multiply round trips through `sudo` to recover detail that is
        // advisory either way.
        let mut can_elevate = true;
        if caller_path.is_some() || available_build.is_some() {
            match elevated(true).output() {
                Ok(out) if out.status.code() == Some(2) => {
                    // Retry without the flag; the shadow check then runs against
                    // the fixed search list only.
                }
                Ok(out) => {
                    let _ = io::stdout().write_all(&out.stdout);
                    let _ = io::stderr().write_all(&out.stderr);
                    match out.status.code() {
                        Some(0) => return,
                        code => std::process::exit(code.unwrap_or(1)),
                    }
                }
                Err(e) => {
                    eprintln!("cannot elevate doctor via {}: {e}", target.display());
                    can_elevate = false;
                }
            }
        }

        if can_elevate {
            match elevated(false).status() {
                Ok(s) if s.success() => return,
                Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                Err(e) => {
                    eprintln!("cannot elevate doctor via {}: {e}", target.display());
                    // Fall through to unprivileged best-effort.
                }
            }
        }
    }

    let config = config.unwrap_or_else(|| PathBuf::from(CONFIG_PATH));

    // The privileged doctor must not open a config it does not own: reject a
    // non-root-owned, group-writable or world-writable file before reading it.
    // The unprivileged path reads the operator's own file as themselves and
    // needs no such check.
    if !unprivileged {
        let service_uid = sudo_secretspec_cli::config::installed_pool(None)
            .ok()
            .map(|(_, uid)| uid);
        if let Err(reason) = assert_privileged_config(&config, service_uid) {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": "config invalid"})
                );
            } else {
                eprintln!("doctor: config invalid ({reason})");
            }
            std::process::exit(1);
        }
    }

    let layout = match sudo_secretspec_cli::load_config(&config) {
        Ok(l) => l,
        Err(e) => {
            if unprivileged {
                // The operator read their own file as themselves; echoing the
                // parse error is safe and useful.
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": format!("{e}")})
                    );
                } else {
                    eprintln!("doctor: config error: {e}");
                }
            } else {
                // Privileged: a parse error can quote the file's contents, so
                // never echo it — an arbitrary `--config` must not leak a
                // root-only file through the error path.
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": "config invalid"})
                    );
                } else {
                    eprintln!("doctor: config invalid");
                }
            }
            std::process::exit(1);
        }
    };

    let report = sudo_secretspec_cli::inspect(
        &layout,
        &sudo_secretspec_cli::InspectOptions {
            caller_path,
            available_build,
        },
    );
    if json {
        let report = serde_json::json!({
            "ok": report.ok, "client_version": client_version,
            "broker_version": broker_version, "findings": report.findings,
        });
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else if report.ok {
        print_boundary_versions(&client_version, &broker_version);
        println!("doctor: OK");
        // Advisories never fail the check, but the operator still needs to see
        // them; they are the only findings that can appear alongside OK.
        for finding in report.findings.iter().filter(|f| f.advisory) {
            print_finding("advisory", finding);
        }
    } else {
        print_boundary_versions(&client_version, &broker_version);
        eprintln!("doctor: FAILED");
        for finding in &report.findings {
            print_finding(
                if finding.advisory {
                    "advisory"
                } else {
                    "error"
                },
                finding,
            );
        }
        std::process::exit(1);
    }
}

fn print_boundary_versions(client: &Option<String>, broker: &Option<String>) {
    println!(
        "client_version={} broker_version={}",
        client.as_deref().unwrap_or("unavailable"),
        broker.as_deref().unwrap_or("unavailable"),
    );
}

fn print_finding(label: &str, finding: &sudo_secretspec_cli::Finding) {
    match &finding.path {
        Some(path) => eprintln!(
            "- [{label}] {} ({}): {}",
            finding.code, path, finding.detail
        ),
        None => eprintln!("- [{label}] {}: {}", finding.code, finding.detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn the_client_family_comes_from_an_explicit_label_first() {
        assert_eq!(detect_client_in(env_of(&[])), "unknown");
        assert_eq!(
            detect_client_in(env_of(&[("CLAUDE_SESSION_ID", "x")])),
            "claude"
        );
        // The explicit label wins over a session variable.
        assert_eq!(
            detect_client_in(env_of(&[
                ("CLAUDE_SESSION_ID", "x"),
                ("SUDO_SECRETSPEC_CLIENT", "hermes"),
            ])),
            "hermes"
        );
        assert_eq!(
            detect_client_in(env_of(&[("SUDO_SECRETSPEC_CLIENT", "fixed-consumer")])),
            "fixed-consumer"
        );
    }

    #[test]
    fn an_unknown_explicit_label_is_never_forwarded() {
        // A label no ledger build knows would make the event unreadable.
        for bad in ["pi", "", "Claude", "claude ", "unknown\n"] {
            let got = detect_client_in(env_of(&[("SUDO_SECRETSPEC_CLIENT", bad)]));
            assert_eq!(got, "unknown", "{bad:?}");
        }
        assert_eq!(
            detect_client_in(env_of(&[
                ("SUDO_SECRETSPEC_CLIENT", "pi"),
                ("CODEX_THREAD_ID", "t"),
            ])),
            "codex",
            "a rejected label falls back to the session variables"
        );
    }

    #[test]
    fn run_scrubs_unresolved_managed_names_before_starting_the_child() {
        let mut child = Command::new("/bin/sh");
        child
            .env("HIDDEN", "ambient")
            .env("OPTIONAL", "stale")
            .env("ORDINARY", "keep");
        apply_run_environment(
            &mut child,
            br#"{"ALLOWED":"fixture","HIDDEN":null,"OPTIONAL":null}"#,
        )
        .unwrap();
        let status = child.args(["-c", r#"test "$ALLOWED" = fixture && test -z "${HIDDEN+x}" && test -z "${OPTIONAL+x}" && test "$ORDINARY" = keep"#]).status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn historical_backup_advisory_does_not_fail_status() {
        let historical = sudo_secretspec_cli::Finding {
            code: "BACKUP_HISTORICAL_UNRESOLVED".into(),
            detail: "preserved historical unknown outcomes".into(),
            path: None,
            advisory: true,
        };
        assert!(!backup_status_needs_attention(&[]));
        assert!(!backup_status_needs_attention(std::slice::from_ref(
            &historical
        )));
        let failure = sudo_secretspec_cli::Finding {
            code: "BACKUP_UNHEALTHY".into(),
            detail: "capture failed".into(),
            path: None,
            advisory: true,
        };
        assert!(backup_status_needs_attention(&[historical, failure]));
    }

    #[test]
    fn all_without_force_still_uses_the_auth_gated_verb() {
        // The defect: only `force` selected `source-restore-force`, so a bare
        // `--all` restore went out over `source-restore`, which sudoers grants
        // NOPASSWD via a wildcard that also matches `--all`.
        assert_eq!(restore_verb(false, true), "source-restore-force");
    }

    #[test]
    fn force_alone_still_uses_the_auth_gated_verb() {
        assert_eq!(restore_verb(true, false), "source-restore-force");
    }

    #[test]
    fn force_and_all_together_still_use_the_auth_gated_verb() {
        assert_eq!(restore_verb(true, true), "source-restore-force");
    }

    #[test]
    fn a_plain_named_restore_uses_the_nopasswd_verb() {
        // This is the one case agents may run unattended: a single named,
        // non-forced restore that refuses rather than overwrites a live value.
        assert_eq!(restore_verb(false, false), "source-restore");
    }

    // Test the service-user-owned and refusal branches even when CI runs as
    // root: otherwise root ownership masks both of the cases the C1 fix covers.
    #[test]
    fn privileged_config_accepts_service_user_ownership() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config.toml");
        std::fs::write(
            &file,
            format!("engine = \"{}\"\n", platform::DEFAULT_BROKER_PATH),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&file, Some(65534), None).unwrap();
        }

        let my_uid = std::fs::symlink_metadata(&file).unwrap().uid();
        assert_ne!(my_uid, 0, "fixture must have an unprivileged owner");

        assert_eq!(assert_privileged_config(&file, Some(my_uid)), Ok(()));
    }

    #[test]
    fn privileged_config_refuses_a_file_owned_by_neither_root_nor_service_user() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config.toml");
        std::fs::write(&file, "x = 1\n").unwrap();
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&file, Some(65534), None).unwrap();
        }

        let my_uid = std::fs::symlink_metadata(&file).unwrap().uid();
        assert_ne!(my_uid, 0, "fixture must have an unprivileged owner");

        // No service user at all: only root is accepted.
        assert_eq!(
            assert_privileged_config(&file, None),
            Err("config is not root- or service-user-owned")
        );
        // A service user that is not the actual owner: still refused.
        assert_eq!(
            assert_privileged_config(&file, Some(my_uid + 1)),
            Err("config is not root- or service-user-owned")
        );
    }

    #[test]
    fn privileged_config_refuses_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target.toml");
        std::fs::write(&target, "x = 1\n").unwrap();
        let link = tmp.path().join("link.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert_eq!(
            assert_privileged_config(&link, Some(12345)),
            Err("config is a symlink")
        );
    }

    #[test]
    fn privileged_config_refuses_a_directory() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            assert_privileged_config(tmp.path(), Some(12345)),
            Err("config is not a regular file")
        );
    }

    #[test]
    fn privileged_config_refuses_a_group_or_world_writable_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config.toml");
        std::fs::write(&file, "x = 1\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();

        let my_uid = std::fs::symlink_metadata(&file).unwrap().uid();
        assert_eq!(
            assert_privileged_config(&file, Some(my_uid)),
            Err("config is group- or world-writable")
        );
    }

    // --- the hint printed after a broker exit -------------------------------
    //
    // It used to be printed on every exit 2, whatever the broker said, so a
    // locked ledger told the operator to re-install the boundary.

    /// What clap 4 prints when an older broker does not know the flag.
    const OLD_BROKER_STDERR: &str = "error: unexpected argument '--reason-sha256' found\n\n  \
         tip: a similar argument exists: '--reason'\n\nUsage: sudo-secretspec __broker \
         <OPERATION>\n\nFor more information, try '--help'.\n";

    #[test]
    fn an_older_broker_rejecting_the_digest_flag_gets_the_install_hint() {
        let hint = broker_hint(2, OLD_BROKER_STDERR).expect("this is the case the hint is for");
        assert!(hint.contains("sudo-secretspec install"), "{hint}");
        assert!(hint.contains("predates"), "{hint}");
    }

    #[test]
    fn a_locked_ledger_gets_a_retry_hint_and_not_the_install_hint() {
        // The report from the issue, verbatim.
        let said = "broker: audit attempt failed: database error: database is locked\n";
        let hint = broker_hint(2, said).expect("a lock is worth explaining");
        assert!(hint.contains("audit ledger"), "{hint}");
        assert!(hint.contains("retry"), "{hint}");
        assert!(!hint.contains("install"), "{hint}");
        assert!(!hint.contains("reason-sha256"), "{hint}");
    }

    #[test]
    fn the_brokers_own_busy_message_gets_the_same_retry_hint() {
        let said = format!(
            "broker: audit attempt failed: {}\n",
            sudo_secretspec_cli::audit::AuditError::Busy
        );
        let hint = broker_hint(2, &said).expect("a lock is worth explaining");
        assert!(
            hint.contains("audit ledger") && hint.contains("retry"),
            "{hint}"
        );
        assert!(!hint.contains("install"), "{hint}");
    }

    #[test]
    fn a_lock_on_another_vault_database_is_not_called_the_audit_ledger() {
        let hint = broker_hint(2, "broker: secret store: database is locked\n")
            .expect("a lock is worth explaining");
        assert!(!hint.contains("audit ledger"), "{hint}");
        assert!(hint.contains("retry"), "{hint}");
    }

    #[test]
    fn other_exit_2_failures_get_no_hint() {
        for said in [
            // The broker's own validation message names the flag too; it is not
            // an old boundary.
            "broker: --reason-sha256 must be the hex SHA-256 of a non-empty reason\n",
            // The case the skill documents as "ignore the hint".
            "broker: audit attempt failed: audit denied: invalid secret name\n",
            "broker: Secret 'X' is not defined in profile 'default'\n",
            "",
        ] {
            assert_eq!(broker_hint(2, said), None, "{said:?}");
        }
    }

    #[test]
    fn only_exit_2_is_explained() {
        // An unrecorded outcome (126) already says so itself, and an operation
        // that ran and failed (1, 125, ...) is not an argument or lock problem.
        for code in [0, 1, 126, 125, 127] {
            assert_eq!(broker_hint(code, OLD_BROKER_STDERR), None, "{code}");
            assert_eq!(
                broker_hint(code, "broker: audit terminal failed: database is locked"),
                None,
                "{code}"
            );
        }
    }

    #[test]
    fn run_broker_hands_back_the_exit_status_and_what_the_broker_said() {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("echo 'broker: audit attempt failed: database is locked' >&2; exit 2");
        let (status, said) = run_broker(&mut command).unwrap();
        assert_eq!(status.code(), Some(2));
        assert!(said.contains("database is locked"), "{said:?}");
        assert!(broker_hint(2, &said).is_some());
    }

    #[test]
    fn run_broker_keeps_a_bounded_copy_of_a_noisy_broker() {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("head -c 300000 /dev/zero | tr '\\0' x >&2");
        let (status, said) = run_broker(&mut command).unwrap();
        assert!(status.success());
        assert_eq!(said.len(), BROKER_STDERR_KEPT);
    }

    #[test]
    fn audit_rotate_parses_pool_discard_archive_dir_and_rejects_conflict() {
        let cli = Cli::try_parse_from(["sudo-secretspec", "audit-rotate", "--yes"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::AuditRotate {
                discard: false,
                archive_dir: None,
                yes: true
            }
        ));
        let cli = Cli::try_parse_from([
            "sudo-secretspec",
            "--pool",
            "blue",
            "audit-rotate",
            "--discard",
            "--yes",
        ])
        .unwrap();
        assert_eq!(cli.pool.as_deref(), Some("blue"));
        assert!(matches!(
            cli.cmd,
            Cmd::AuditRotate {
                discard: true,
                archive_dir: None,
                yes: true
            }
        ));
        assert!(
            Cli::try_parse_from([
                "sudo-secretspec",
                "audit-rotate",
                "--discard",
                "--archive-dir",
                "/var/db/custom",
            ])
            .is_err()
        );
    }

    #[test]
    fn replication_subcommands_parse_and_validate_slot_mappings() {
        let cli =
            Cli::try_parse_from(["sudo-secretspec", "--pool", "blue", "replication", "status"])
                .unwrap();
        assert_eq!(cli.pool.as_deref(), Some("blue"));
        assert!(matches!(
            cli.cmd,
            Cmd::Replication {
                command: ReplicationCmd::Status
            }
        ));

        let cli = Cli::try_parse_from([
            "sudo-secretspec",
            "replication",
            "keygen",
            "--kind",
            "recipient",
            "--output",
            "/tmp/recipient.key",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Replication {
                command: ReplicationCmd::Keygen {
                    kind: ReplicationKeyKind::Recipient,
                    ..
                }
            }
        ));

        let cli = Cli::try_parse_from([
            "sudo-secretspec",
            "replication",
            "capture",
            "--relay",
            "/tmp/relay",
            "--reason",
            "publish checkpoint",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Replication {
                command: ReplicationCmd::Capture { .. }
            }
        ));

        let slot = uuid::Uuid::new_v4();
        let parsed = parse_slot_mappings(&[format!("{slot}=SYNCED_API_KEY")]).unwrap();
        assert_eq!(
            parsed.get(&slot).map(String::as_str),
            Some("SYNCED_API_KEY")
        );
        assert!(parse_slot_mappings(&["not-a-slot".into()]).is_err());
        assert!(parse_slot_mappings(&[format!("{slot}= ")]).is_err());
    }
}
