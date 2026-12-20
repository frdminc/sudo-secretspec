# NixOS VM test for the declared sudo-secretspec boundary.
#
# Boots two minimal NixOS machines with the module enabled, one on sudo and one
# on sudo-rs, each with an operator user `dann` (deliberately NOT in `wheel`, so
# the module's sudoers policy is the only thing granting anything to that user),
# then asserts the boundary on each:
#
#   * exactly the twelve mediated broker verbs and `audit-verify` are NOPASSWD —
#     14 grant lines including the legacy audit-verify diagnostic entry;
#   * no blanket `NOPASSWD: ALL` grant sneaks in;
#   * the broker's `Defaults!` line is exactly as emitted (env_reset, HOME
#     pinned, /run/current-system secure_path, umask 0077, always_set_home);
#   * the authenticated commands (`source-restore-force`, `source-destroy`) and
#     the macOS-only diagnostic (`doctor`) are NOT NOPASSWD — sudo demands a
#     password for them;
#   * no cached credential pays for them (`timestamp_timeout=0`), and the Linux
#     policy carries no macOS client line.
#
# The runtime assertions run as the operator, never as root: root is exempt from
# the NOPASSWD restriction, so `sudo -n -u <svc> ...` from root would always
# exec the broker regardless of grant. `sudo -u dann sudo -n ...` drops to the
# operator first, where `-n` (non-interactive) succeeds iff the verb is granted
# and otherwise fails with "a password is required".
#
# A granted verb is exercised with a real long option (`--client vmtest`, what
# the public client appends): the grant is `<broker> __broker <verb> *`, and the
# broker itself refuses a first argument that is not a long option.
# `audit-verify` is granted exactly (no wildcard) with the compiled release.
# `source-restore --all` matches the wildcard, so sudo does NOT prompt — but the
# broker must refuse
# the mass restore itself (exit 2); with `declarations = null` the broker bails
# at manifest load before that guard, so here we assert only "no password
# demanded + non-zero exit", the exact refusal being a Rust unit test.
#
# This is a `testers.nixosTest`: it needs a hypervisor (QEMU), so it only runs on Linux
# and only in CI (Forgejo/Hyades), not on a macOS dev box. The module's
# import-from-derivation (the `print-sudoers` runCommand) also requires
# `allow-import-from-derivation = true` when evaluating the flake.
{
  pkgs,
  self,
}: pkgs.testers.nixosTest {
  name = "sudo-secretspec";

  nodes =
    let
      boundary = {
        imports = [ self.nixosModules.default ];

        services.sudo-secretspec = {
          enable = true;
          operator = "dann";
          # No declarations: the vault/manager is out of scope for this test,
          # which is only about the sudoers boundary. The broker never actually
          # runs a credential operation here.
          declarations = null;
        };

        users.users.dann = {
          isNormalUser = true;
          description = "operator (test)";
        };
      };
    in
    {
      machine = boundary;

      sudors = {
        imports = [ boundary ];
        security.sudo.enable = false;
        security.sudo-rs.enable = true;
      };
    };

  testScript =
    { nodes, ... }:
    ''
      # The broker store path is interpolated by Nix into this line as a Python
      # string literal (not a Nix `let` binding), so the f-strings below can use
      # it. A Nix `let` value would never reach the Python script: `{broker}`
      # here is Python syntax, not Nix interpolation.
      broker = "${nodes.machine.config.services.sudo-secretspec.package}/libexec/sudo-secretspec"

      # How each implementation reports that it will not run a command under `-n`.
      def refused_by_sudo(text):
          return any(
              message in text
              for message in [
                  "a password is required",
                  "authentication is required",
                  "I'm sorry",
              ]
          )

      start_all()

      for node in [machine, sudors]:
          node.wait_for_unit("multi-user.target")

          # ---- backups and the user CLI are opt-in ------------------------------
          # `backup-test.nix` covers the enabled side. Here neither is configured,
          # so nothing of theirs may exist.
          for absent in [
              "systemctl cat sudo-secretspec-backup.service",
              "systemctl cat sudo-secretspec-backup-config.service",
              "systemctl cat sudo-secretspec-backup-observer.service",
              "command -v sudo-secretspec-observer-benchmark",
              "test -e /etc/sudo-secretspec-backup.json",
              "test -e /var/lib/sudo-secretspec-backup",
              "test -e /run/sudo-secretspec-backup",
              "command -v secretspec",
          ]:
              node.fail(absent)

          # ---- the emitted policy, verbatim ------------------------------------
          # The module's `extraConfig` lands in /etc/sudoers, appended LAST (after
          # the `%wheel` extraRules block), so our NOPASSWD grants win on
          # last-match-wins.
          sudoers = node.succeed("cat /etc/sudoers")

          broker_lines = [l for l in sudoers.splitlines() if "__broker" in l]
          assert len(broker_lines) == 14, f"expected 14 broker grant lines, got {len(broker_lines)}\n{sudoers}"
          assert all("NOPASSWD:" in l for l in broker_lines), f"broker grants must all be NOPASSWD:\n{sudoers}"
          assert not any("NOPASSWD: ALL" in l for l in broker_lines), f"no blanket grant may exist:\n{sudoers}"

          # The exact broker Defaults! line: env_reset, HOME pinned, the
          # /run/current-system secure_path, umask 0077, always_set_home.
          expected_defaults = f'Defaults!{broker} env_reset,env_keep-="HOME",secure_path=/run/current-system/sw/bin:/run/wrappers/bin,umask=0077,always_set_home,timestamp_timeout=0'
          assert expected_defaults in sudoers, f"missing/incorrect broker Defaults! line:\n{sudoers}"

          # No macOS-only client line, no doctor grant.
          assert sudoers.count("timestamp_timeout=0") == 1, "only the broker line sets timestamp_timeout=0"
          assert " doctor" not in sudoers, "Linux policy must not grant doctor"
          version = node.succeed(f"{broker} --version").split()[-1]
          frame = f"--client-version {version}"

          # ---- runtime: each mediated verb is NOPASSWD with a long option -------
          for verb in [
              "source-add", "source-set", "source-delete", "source-undeclare",
              "source-get", "source-check", "source-export", "source-template-check",
              "source-schema", "source-export-declarations", "source-restore",
              "history",
          ]:
              out = node.execute(
                  f"sudo -u dann sudo -n -u sudo-secretspec {broker} __broker {verb} {frame} --client vmtest 2>&1"
              )
              assert not refused_by_sudo(out[1]), f"{verb} demanded a password:\n{out[1]}"

          # sudo lets a positional or short-option argument through the wildcard;
          # the broker refuses it before reading anything.
          for verb, arguments in [("source-get", "NAME"), ("source-get", "-h"), ("source-check", "x --client vmtest")]:
              out = node.execute(
                  f"sudo -u dann sudo -n -u sudo-secretspec {broker} __broker {verb} {frame} {arguments} 2>&1"
              )
              assert not refused_by_sudo(out[1]), f"{arguments}:\n{out[1]}"
              assert out[0] == 2 and "must be a --option" in out[1], f"{arguments} was not refused:\n{out[1]}"

          # audit-verify is granted exactly (no wildcard) for the current release.
          out = node.execute(
              f"sudo -u dann sudo -n -u sudo-secretspec {broker} __broker audit-verify {frame} 2>&1"
          )
          assert not refused_by_sudo(out[1]), f"audit-verify demanded a password:\n{out[1]}"

          # source-restore --all matches the wildcard (sudo does NOT prompt), but
          # the broker refuses the mass restore (exit 2).
          out = node.execute(
              f"sudo -u dann sudo -n -u sudo-secretspec {broker} __broker source-restore {frame} --all --to 1 --client vmtest 2>&1"
          )
          assert not refused_by_sudo(out[1]), f"source-restore --all demanded a password:\n{out[1]}"
          assert out[0] != 0, f"source-restore --all unexpectedly succeeded:\n{out[1]}"

          # ---- runtime: authenticated + diagnostic verbs are NOT NOPASSWD -------
          for forbidden in ["source-restore-force --all", "source-destroy --all", "doctor"]:
              out = node.execute(
                  f"sudo -u dann sudo -n -u sudo-secretspec {broker} __broker {forbidden} 2>&1"
              )
              assert out[0] != 0 and refused_by_sudo(out[1]), f"{forbidden} was not password-gated:\n{out[1]}"
    '';
}
