# Declarative encrypted vault backups (0.21.1-sudo.10+): the NixOS counterpart
# of `sudo-secretspec/backup/install.py`, running the same unmodified
# `backup.py` shipped inside the package.
#
# Opt-in through `services.sudo-secretspec.backup.enable`. Nothing here is
# declared while that is false. Deletion attribution is a second opt-in under
# `backup.observer`.
#
# Nothing secret enters the Nix store. The module takes *paths* to private keys
# and the public age recipient (or derives it on the host). The protected
# configuration, `/etc/sudo-secretspec-backup.json`, is assembled on the host by
# a oneshot unit because it also needs the service account's numeric ids, which
# NixOS allocates at activation. It is a regular root-owned 0600 file (the
# client refuses a symlink, so `environment.etc`'s default cannot be used), it
# exists only while that unit is active, and it is rebuilt on every boot.
#
# The module does not create keys, trust a host key, or bootstrap the mirror:
# those are explicit operator actions.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.sudo-secretspec;
  backup = cfg.backup;
  inherit (lib) mkOption mkEnableOption mkIf optionalAttrs types;

  # Fixed: the client compiles in the configuration and health paths.
  configPath = "/etc/sudo-secretspec-backup.json";
  stateDir = "/var/lib/sudo-secretspec-backup";
  healthDir = "/run/sudo-secretspec-backup";
  keyDir = "/root/.config/sudo-secretspec-backup";

  # The same immutable store paths the client was compiled to execute.
  helper = "${cfg.package}/${cfg.package.passthru.backupHelper}";
  python = cfg.package.passthru.backupPython;

  # The compact archive format (0.21.1-sudo.11+), selected by `compact.archive`.
  compact = backup.compact;
  useCompact = compact.archive != null;
  mirrors = lib.filter (url: url != null) [
    backup.remote
    compact.remote
  ];
  localMirrors = lib.filter (lib.hasPrefix "/") mirrors;

  # Deletion attribution ships beside the backup helper (0.21.1-sudo.10+).
  observer = backup.observer;
  helperDir = "${observer.package}/libexec/sudo-secretspec-backup";
  observerState = "${stateDir}/observer";
  # No PATH lookup: the tracer sits beside the helpers and every synthetic
  # actor is an immutable store path.
  benchmarkCommand = pkgs.writeShellScriptBin "sudo-secretspec-observer-benchmark" ''
    exec ${python} -I ${helperDir}/benchmark.py ${
      lib.escapeShellArgs (
        lib.concatMap (name: [
          "--tool"
          "${name}=${pkgs.coreutils}/bin/${name}"
        ]) [ "mv" "rm" "rmdir" ]
      )
    } "$@"
  '';

  # git hands this string to a shell, hence the quoting.
  sshCommand = lib.escapeShellArgs [
    "${config.programs.ssh.package}/bin/ssh"
    "-i"
    backup.sshIdentityFile
    "-o"
    "IdentitiesOnly=yes"
    "-o"
    "BatchMode=yes"
    "-o"
    "ConnectTimeout=10"
    "-o"
    "StrictHostKeyChecking=yes"
    "-o"
    "UserKnownHostsFile=${backup.knownHostsFile}"
  ];

  # Everything in the configuration that is known at evaluation time. This file
  # is world-readable in the store: paths and public values only.
  template = (pkgs.formats.json { }).generate "sudo-secretspec-backup-template.json" (
    {
      vault = cfg.vault;
      state = stateDir;
      identity = backup.identityFile;
      age = "${pkgs.age}/bin/age";
      git = "${pkgs.gitMinimal}/bin/git";
      ssh_command = sshCommand;
      health_file = "${healthDir}/status.json";
      min_free_bytes = backup.minFreeBytes;
      snapshot_memory_limit_bytes = backup.snapshotMemoryLimitBytes;
      expected_databases = [
        "secrets.db"
        "broker-audit.sqlite3"
        "broker-history.sqlite3"
      ];
    }
    // optionalAttrs (backup.remote != null) { remote = backup.remote; }
    // optionalAttrs useCompact {
      compact_archive = compact.archive;
      compact_remote = compact.remote;
      compact_push_batch_bytes = compact.pushBatchBytes;
      compact_memory_limit_bytes = compact.memoryLimitBytes;
    }
    // optionalAttrs (backup.auditBatchSeconds != 0) {
      audit_batch_seconds = backup.auditBatchSeconds;
    }
    // optionalAttrs (backup.minChangeIntervalSeconds != 0) {
      min_change_interval_seconds = backup.minChangeIntervalSeconds;
    }
    // optionalAttrs (backup.auditAnchorFile != null) { audit_anchor = backup.auditAnchorFile; }
    // optionalAttrs (backup.notifyCommand != [ ]) { notify_argv = backup.notifyCommand; }
  );

  # An absolute runtime path, outside both the world-readable store and the
  # vault (a key inside the vault would be captured into its own backup).
  hostPath =
    path:
    lib.hasPrefix "/" path
    && !(lib.hasInfix "\n" path)
    && !(lib.hasPrefix "${builtins.storeDir}/" path)
    && !(lib.hasInfix "/../" "${path}/")
    && !(lib.hasPrefix "${cfg.vault}/" path);

  pathAssertion = name: path: {
    assertion = hostPath path;
    message = "services.sudo-secretspec.backup.${name} must be an absolute path on the host, outside ${builtins.storeDir} and outside the vault.";
  };

  # A git remote without an embedded password or token.
  safeRemote =
    url:
    url != ""
    && !(lib.hasPrefix "-" url)
    && !(lib.hasInfix "\n" url)
    # `scheme://user:password@host`, or any userinfo on HTTP(S).
    && builtins.match "[A-Za-z][A-Za-z0-9+.-]*://[^/@]*:[^/]*@.*" url == null
    && builtins.match "[Hh][Tt][Tt][Pp][Ss]?://[^/]*@.*" url == null;

  # Where a compact archive may not be: volatile, read-only for the sandboxed
  # service, or inside what the full format and the keys already use.
  archiveForbidden = [
    "${stateDir}/history"
    "${stateDir}/observer"
    keyDir
    "/tmp"
    "/var/tmp"
    "/run"
    "/var/run"
    "/dev"
    "/proc"
    "/sys"
    "/home"
    "/root"
    "/etc"
    "/usr"
    "/boot"
    "/efi"
  ];

  # A directory of its own: durable, writable by the sandboxed service, and
  # apart from the vault, the keys and the full-format history.
  dedicatedArchive =
    path:
    let
      inside = root: lib.hasPrefix "${root}/" "${path}/";
      contains = other: lib.hasPrefix "${path}/" "${other}/";
    in
    hostPath path
    && !(lib.hasSuffix "/" path)
    && !(lib.hasInfix "//" path)
    && !(lib.hasInfix "/./" "${path}/")
    && !(lib.any contains [
      stateDir
      cfg.vault
      keyDir
      healthDir
    ])
    && !(lib.any inside archiveForbidden);
in
{
  options.services.sudo-secretspec.backup = {
    enable = mkEnableOption "encrypted, append-only backups of the sudo-secretspec vault (0.21.1-sudo.10+)";

    observer = {
      installBenchmark = mkEnableOption ''
        the `sudo-secretspec-observer-benchmark` command, without starting any
        observer (0.21.1-sudo.10+). Run it as root for its full ten minutes
        before enabling `services.sudo-secretspec.backup.observer.enable`
      '';

      enable = mkEnableOption ''
        deletion attribution for the vault (0.21.1-sudo.10+). The service
        refuses to observe unless the benchmark passed on this host for the
        running kernel (Linux 5.19 or later with BTF),
        these helpers and this tracer, so run it again after
        any of them changes
      '';

      package = mkOption {
        type = types.package;
        default = pkgs.callPackage ./observer.nix { };
        defaultText = lib.literalExpression "pkgs.callPackage ./observer.nix { }";
        description = "Observer helpers and compiled kernel tracer (0.21.1-sudo.10+).";
      };
    };

    compact = {
      archive = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "${stateDir}/compact";
        description = ''
          New dedicated directory for the compact archive (0.21.1-sudo.11+),
          which stores only changed pages for each point. Recommended for a new
          installation; set `compact.remote` too and leave `remote` unset. A
          host with full-format history must first migrate it with
          `compact-migrate` (see BACKUPS.md) and keep `remote`: until that
          migration is complete no backup configuration is written. Its parent
          must be owned by root and not writable by others.
        '';
      };

      remote = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "backup@mirror.example.net:/srv/backup/vault-compact.git";
        description = ''
          New, empty bare mirror for the compact archive (0.21.1-sudo.11+),
          prepared like `remote` and never the same repository. Required with
          `compact.archive`.
        '';
      };

      pushBatchBytes = mkOption {
        type = types.ints.positive;
        default = 4194304;
        description = "Ciphertext grouped into one compact catch-up push (0.21.1-sudo.11+).";
      };

      memoryLimitBytes = mkOption {
        type = types.ints.positive;
        default = 1073741824;
        description = "Largest total file size of one compact point held in memory (0.21.1-sudo.11+).";
      };
    };

    auditBatchSeconds = mkOption {
      type = types.ints.between 0 300;
      default = 0;
      description = "Maximum seconds for grouping audit-only writes (0.21.1-sudo.11+). Keep minChangeIntervalSeconds at zero when enabled.";
    };

    minChangeIntervalSeconds = mkOption {
      type = types.ints.unsigned;
      default = 0;
      description = ''
        Minimum spacing between change-triggered captures (0.21.1-sudo.11+).
        The hourly capture is unaffected.
      '';
    };

    remote = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "backup@mirror.example.net:/srv/backup/vault.git";
      description = ''
        Mirror of the full format, required unless `compact.archive` is set
        (0.21.1-sudo.11+).
        Git remote that receives every encrypted snapshot (0.21.1-sudo.10+):
        an SSH `user@host:/path` or `ssh://` URL, or an absolute local path.
        Create it as a bare repository beforehand, with
        `receive.denyDeletes` and `receive.denyNonFastForwards` set to `true`.
        The value is stored in the world-readable Nix store, so it must not
        carry a password or token.
      '';
    };

    recipient = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "age1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sjxs63r";
      description = ''
        Public age (or SSH) recipient that snapshots are encrypted to
        (0.21.1-sudo.10+). When null it is derived on the host from
        `identityFile`. Set it to keep the private identity off this machine
        until a restore.
      '';
    };

    identityFile = mkOption {
      type = types.str;
      default = "${keyDir}/recovery.agekey";
      description = ''
        Path on the host to the private age identity used by
        `sudo-secretspec backup restore` (0.21.1-sudo.10+). A root-owned file
        that group and others cannot access. Give a string, never a Nix path
        literal, which would copy the key into the store. Keep an independent
        copy off this machine: without it no snapshot can be decrypted.
      '';
    };

    sshIdentityFile = mkOption {
      type = types.str;
      default = "${keyDir}/mirror_ed25519";
      description = ''
        Path on the host to the private SSH key for the mirror
        (0.21.1-sudo.10+), root-owned and inaccessible to group and others.
        Unused when `remote` is a local path.
      '';
    };

    knownHostsFile = mkOption {
      type = types.str;
      default = "${keyDir}/known_hosts";
      description = ''
        Path on the host to the `known_hosts` file that pins the mirror's host
        key (0.21.1-sudo.10+). Host key checking is always strict.
      '';
    };

    auditAnchorFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Path on the host to an explicit offline-recovery audit anchor
        (0.21.1-sudo.10+). Root-owned, mode 0600, in root-controlled
        directories, outside the vault. Leave null unless a recovery produced
        one.
      '';
    };

    minFreeBytes = mkOption {
      type = types.ints.unsigned;
      default = 1073741824;
      description = "Free space required on the state filesystem before a capture (0.21.1-sudo.10+).";
    };

    snapshotMemoryLimitBytes = mkOption {
      type = types.ints.positive;
      default = 536870912;
      description = "Largest database captured through the in-memory snapshot (0.21.1-sudo.10+).";
    };

    notifyCommand = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = ''
        Optional command run as root with one incident message appended
        (0.21.1-sudo.10+). Incidents always reach the journal. The arguments
        are stored in the world-readable Nix store, so they must hold no
        credential.
      '';
    };
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          # Never ignore an attribution opt-in silently.
          assertion = (backup.observer.enable || backup.observer.installBenchmark) -> backup.enable;
          message = "services.sudo-secretspec.backup.observer needs services.sudo-secretspec.backup.enable.";
        }
      ];
    }
    (mkIf backup.enable {
      environment.systemPackages = mkIf (observer.enable || observer.installBenchmark) [
        benchmarkCommand
      ];

      systemd.services.sudo-secretspec-backup-observer = mkIf observer.enable {
        description = "sudo-secretspec vault deletion attribution";
        wantedBy = [ "multi-user.target" ];
        after = [
          "local-fs.target"
          "systemd-tmpfiles-setup.service"
        ];
        startLimitIntervalSec = 0;
        # The same settings as the unit the Debian/Ubuntu installer writes.
        serviceConfig = {
          Type = "simple";
          ExecStart = "${python} -I ${helperDir}/observer.py observe ${
            lib.escapeShellArgs [
              "--state"
              observerState
              "--vault"
              cfg.vault
            ]
          }";
          Restart = "on-failure";
          RestartSec = 30;
          # Not qualified on this host: stay failed until benchmarked.
          RestartPreventExitStatus = 2;
          KillMode = "mixed";
          TimeoutStopSec = 30;
          UMask = "0077";
          NoNewPrivileges = true;
          PrivateTmp = true;
          ProtectSystem = "full";
          ProtectHome = "read-only";
          ProtectControlGroups = true;
          RestrictSUIDSGID = true;
          LockPersonality = true;
        };
      };

      assertions = [
        {
          assertion = backup.auditBatchSeconds == 0 || backup.minChangeIntervalSeconds == 0;
          message = "Choose either audit-only batching or minimum spacing for all backup captures.";
        }
        {
          assertion = cfg.enable;
          message = "services.sudo-secretspec.backup needs services.sudo-secretspec.enable.";
        }
        {
          assertion = cfg.vault != stateDir;
          message = "services.sudo-secretspec.vault must differ from the backup state directory (${stateDir}).";
        }
        (pathAssertion "identityFile" backup.identityFile)
        (pathAssertion "sshIdentityFile" backup.sshIdentityFile)
        (pathAssertion "knownHostsFile" backup.knownHostsFile)
        {
          assertion = backup.auditAnchorFile == null || hostPath backup.auditAnchorFile;
          message = "services.sudo-secretspec.backup.auditAnchorFile must be an absolute path on the host, outside ${builtins.storeDir} and outside the vault.";
        }
        {
          assertion = backup.remote != null || useCompact;
          message = "services.sudo-secretspec.backup needs compact.archive with compact.remote (recommended for a new installation), or remote.";
        }
        {
          assertion = backup.remote == null || safeRemote backup.remote;
          message = "services.sudo-secretspec.backup.remote must be a git remote without an embedded password or token.";
        }
        {
          assertion = compact.remote == null || safeRemote compact.remote;
          message = "services.sudo-secretspec.backup.compact.remote must be a git remote without an embedded password or token.";
        }
        {
          assertion = useCompact == (compact.remote != null);
          message = "services.sudo-secretspec.backup.compact needs both archive and remote.";
        }
        {
          assertion = compact.remote == null || compact.remote != backup.remote;
          message = "services.sudo-secretspec.backup.compact.remote must differ from remote.";
        }
        {
          assertion = !useCompact || dedicatedArchive compact.archive;
          message = "services.sudo-secretspec.backup.compact.archive must be a dedicated, durable host directory, apart from the vault, keys and full-format history.";
        }
        {
          assertion =
            backup.recipient == null
            || builtins.match "(age1[0-9a-z]+|ssh-(ed25519|rsa) [^\n]+)" backup.recipient != null;
          message = "services.sudo-secretspec.backup.recipient must be a public `age1…` or SSH recipient, never a private identity.";
        }
      ];

      # Recreated on every boot, so the public health parent survives reboots even
      # before the services run.
      systemd.tmpfiles.rules = [
        "d ${stateDir} 0700 root root -"
        "d ${healthDir} 0755 root root -"
      ];

      systemd.services.sudo-secretspec-backup-config = {
        description = "sudo-secretspec protected backup configuration";
        wantedBy = [ "multi-user.target" ];
        after = [ "systemd-tmpfiles-setup.service" ];
        path = [
          pkgs.age
          pkgs.coreutils
          pkgs.getent
          pkgs.jq
        ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          UMask = "0077";
        };
        script = ''
          set -euo pipefail

          fail() {
            echo "sudo-secretspec backup: $1" >&2
            exit 1
          }

          # A key that is present must be private. A symlink (as secret managers
          # create) is followed, but never into the world-readable store.
          check_private_key() {
            local path=$1 real owner mode
            [[ -e $path ]] || return 0
            real=$(realpath -e -- "$path")
            [[ $real != ${builtins.storeDir}/* ]] || fail "private key resolves into the Nix store: $path"
            [[ -f $real ]] || fail "private key is not a regular file: $path"
            read -r owner mode < <(stat -c '%u %a' -- "$real")
            [[ $owner == 0 ]] && (( (8#$mode & 8#077) == 0 )) \
              || fail "private key must be root-owned and inaccessible to group and others: $path"
          }
          identity=${lib.escapeShellArg backup.identityFile}
          check_private_key "$identity"
          check_private_key ${lib.escapeShellArg backup.sshIdentityFile}

          recipient=${lib.escapeShellArg (toString backup.recipient)}
          if [[ -z $recipient ]]; then
            [[ -f $identity ]] \
              || fail "no recovery identity at $identity; create it or set services.sudo-secretspec.backup.recipient"
            recipient=$(age-keygen -y "$identity")
          fi

          install -d -m 0700 -o root -g root ${stateDir}
          install -d -m 0755 -o root -g root ${healthDir}
          ${lib.optionalString useCompact ''

            # A rebuild never changes the format of existing history by itself.
            archive=${lib.escapeShellArg compact.archive}
            # The same places again, after following links on this host.
            resolved=$(realpath -m -- "$archive")
            for root in ${lib.escapeShellArgs archiveForbidden} ${lib.escapeShellArg cfg.vault}; do
              [[ $resolved != "$root" && $resolved != "$root"/* ]] \
                || fail "compact archive $archive resolves into $root"
            done
            for item in ${lib.escapeShellArgs [ stateDir cfg.vault keyDir healthDir ]}; do
              [[ $(realpath -m -- "$item")/ != "''${resolved%/}"/* ]] \
                || fail "compact archive $archive resolves to a directory holding $item"
            done
            existing=$resolved
            while [[ ! -e $existing ]]; do existing=''${existing%/*}; existing=''${existing:-/}; done
            case $(stat -f -c %T -- "$existing") in
              tmpfs | ramfs) fail "compact archive $archive is on a memory filesystem" ;;
            esac
            if [[ -e ${stateDir}/history ]]; then
              jq -e '.complete == true' "$archive/migration.json" >/dev/null 2>&1 \
                || fail "full-format history exists and $archive holds no completed migration of it; remove backup.compact, run compact-migrate (see BACKUPS.md), then enable it"
            fi
          ''}

          vault_uid=$(id -u ${lib.escapeShellArg cfg.serviceUser})
          vault_gid=$(getent group ${lib.escapeShellArg cfg.serviceGroup} | cut -d: -f3)

          temporary=$(mktemp /etc/.sudo-secretspec-backup.XXXXXX)
          trap 'rm -f -- "$temporary"' EXIT
          jq --arg recipient "$recipient" --argjson uid "$vault_uid" --argjson gid "$vault_gid" \
            '. + {recipient: $recipient, vault_uid: $uid, vault_gid: $gid}' \
            ${template} > "$temporary"
          chown root:root "$temporary"
          chmod 0600 "$temporary"
          mv -fT -- "$temporary" ${configPath}
        '';
        # Disabling backups stops this unit, which removes what it wrote. Keys,
        # state and history are never deleted.
        preStop = ''
          rm -f -- ${configPath}
        '';
      };

      systemd.services.sudo-secretspec-backup = {
        description = "sudo-secretspec encrypted vault backups";
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        requires = [ "sudo-secretspec-backup-config.service" ];
        after = [
          "network-online.target"
          "sudo-secretspec-backup-config.service"
        ];
        # The helper reads its configuration once, at start.
        restartTriggers = [
          template
          (toString backup.recipient)
        ];
        startLimitIntervalSec = 0;
        # The same settings as the unit the Debian/Ubuntu installer writes.
        serviceConfig = {
          Type = "simple";
          ExecStart = "${python} -I ${helper} --config ${configPath} watch";
          Restart = "always";
          RestartSec = 30;
          UMask = "0077";
          NoNewPrivileges = true;
          PrivateTmp = true;
          ProtectSystem = "full";
          ProtectHome = "read-only";
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          RestrictSUIDSGID = true;
          LockPersonality = true;
        }
        # A local mirror may live under a directory `ProtectHome` makes
        # read-only. `-`: an absent mirror must not stop local capture.
        // optionalAttrs (localMirrors != [ ]) {
          ReadWritePaths = map (path: "-${path}") localMirrors;
        };
      };
    })
  ];
}
