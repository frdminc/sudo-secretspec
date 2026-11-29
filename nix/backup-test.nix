# NixOS VM test for the declared encrypted backups and the packaged engines.
#
# One machine is both the vault host and, over loopback SSH, its mirror. The
# real packaged broker writes the vault; the packaged, unmodified `backup.py`
# captures, encrypts, mirrors and restores it. Asserted, in order:
#
#   * without keys the configuration unit fails and writes nothing;
#   * the protected configuration is a root-owned 0600 regular file, holds no
#     private key, and the installed helper is the repository's `backup.py`;
#   * capture and mirroring, the public `backup status|run|restore` commands,
#     change detection, and capture that survives a mirror outage;
#   * restore into an isolated directory, never over the live vault;
#   * all of it again after a reboot;
#   * disabling backups removes the units and configuration and keeps the keys
#     and history.
#
# Every key is generated inside the VM at test time, so none enters the store.
{
  pkgs,
  self,
}: pkgs.testers.nixosTest {
  name = "sudo-secretspec-backup";

  nodes.machine =
    { lib, pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];

      services.sudo-secretspec = {
        enable = true;
        operator = "dann";
        cli.enable = true;
        declarations = pkgs.writeText "secretspec.toml" ''
          [project]
          name = "backup-vm-test"
          revision = "1.0"

          [profiles.default]
          BACKUP_PROBE = { description = "Disposable VM test value" }
        '';
        backup = {
          enable = true;
          remote = "mirror@localhost:/home/mirror/vault.git";
          # The test disk is smaller than the 1 GiB production floor.
          minFreeBytes = 64 * 1024 * 1024;
        };
      };

      users.users.dann = {
        isNormalUser = true;
        description = "operator (test)";
      };
      users.users.mirror = {
        isNormalUser = true;
        description = "backup mirror (test)";
      };
      services.openssh.enable = true;

      environment.systemPackages = [
        pkgs.age
        pkgs.git
        pkgs.jq
      ];
      environment.etc."sudo-secretspec-test/backup.py".source = ../sudo-secretspec/backup/backup.py;

      specialisation.backup-disabled.configuration = {
        services.sudo-secretspec.backup.enable = lib.mkForce false;
      };
      system.switch.enable = true;
      virtualisation.diskSize = 4096;
    };

  testScript =
    { nodes, ... }:
    let
      cfg = nodes.machine.config.services.sudo-secretspec;
    in
    ''
      import json

      package = "${cfg.package}"
      cli_version = "${cfg.cli.package.version}"
      helper = f"{package}/libexec/sudo-secretspec-backup/backup.py"
      config = "/etc/sudo-secretspec-backup.json"
      health = "/run/sudo-secretspec-backup/status.json"
      state = "/var/lib/sudo-secretspec-backup"
      keys = "/root/.config/sudo-secretspec-backup"
      mirror = "git --git-dir=/home/mirror/vault.git"
      units = [
          "sudo-secretspec-backup-config.service",
          "sudo-secretspec-backup.service",
      ]
      healthy = (
          ".format == 1 and .commit != null and .commit == .mirrored_commit "
          "and .capture_error == null and .mirror_error == null"
      )


      def set_probe(value: str) -> None:
          machine.succeed(
              f"printf %s {value} | su dann -c 'sudo-secretspec set BACKUP_PROBE --reason vm-test'"
          )


      def get_probe() -> str:
          return machine.succeed(
              "su dann -c 'sudo-secretspec get BACKUP_PROBE --reason vm-test'"
          ).strip()


      def current_commit() -> str:
          return str(json.loads(machine.succeed(f"cat {health}"))["commit"])


      def wait_healthy(after: str = "none") -> str:
          machine.wait_until_succeeds(
              f"jq -e --arg old {after} '{healthy} and .commit != $old' {health}",
              timeout=180,
          )
          return current_commit()


      def mirror_head() -> str:
          return machine.succeed(f"su mirror -c '{mirror} rev-parse refs/heads/main'").strip()


      def check_protected_files() -> None:
          expected = {
              config: "root:root 600 regular file",
              health: "root:root 644 regular file",
              state: "root:root 700 directory",
              "/run/sudo-secretspec-backup": "root:root 755 directory",
          }
          for path, want in expected.items():
              got = machine.succeed(f"stat -c '%U:%G %a %F' {path}").strip()
              assert got == want, f"{path}: expected {want}, got {got}"


      start_all()
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("sshd.service")
      machine.wait_for_open_port(22)

      # ---- the packaged user CLI --------------------------------------------
      assert cli_version in machine.succeed("secretspec --version")
      machine.succeed(
          "mkdir /tmp/cli && printf '%s\\n' '[project]' 'name = \"cli\"' 'revision = \"1.0\"' "
          "'[profiles.default]' 'CLI_PROBE = { description = \"probe\" }' > /tmp/cli/secretspec.toml"
      )
      out = machine.succeed(
          "CLI_PROBE=from-env secretspec -f /tmp/cli/secretspec.toml get CLI_PROBE --provider env://"
      )
      assert out.strip() == "from-env", out

      # ---- no keys: fail closed, but keep the health parent ------------------
      machine.wait_until_succeeds("systemctl is-failed sudo-secretspec-backup-config.service")
      machine.fail("systemctl is-active sudo-secretspec-backup.service")
      machine.fail(f"test -e {config}")
      machine.succeed("test -d /run/sudo-secretspec-backup")

      # ---- operator provisioning, on the host only ---------------------------
      machine.succeed(
          f"umask 077 && mkdir -p {keys} && age-keygen -o {keys}/recovery.agekey "
          f"&& ssh-keygen -q -t ed25519 -N \"\" -f {keys}/mirror_ed25519"
      )
      machine.succeed(
          "printf 'localhost %s\\n' \"$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)\" "
          f"> {keys}/known_hosts"
      )
      machine.succeed(
          "install -d -m 700 -o mirror -g users /home/mirror/.ssh && "
          f"install -m 600 -o mirror -g users {keys}/mirror_ed25519.pub /home/mirror/.ssh/authorized_keys"
      )
      machine.succeed(
          "su mirror -c 'git init --quiet --bare --initial-branch=main /home/mirror/vault.git' && "
          f"su mirror -c '{mirror} config receive.denyDeletes true' && "
          f"su mirror -c '{mirror} config receive.denyNonFastForwards true'"
      )

      # ---- a private key readable beyond root is refused ---------------------
      machine.succeed(f"chmod 640 {keys}/recovery.agekey")
      machine.fail("systemctl restart sudo-secretspec-backup-config.service")
      machine.fail(f"test -e {config}")
      machine.succeed(f"chmod 600 {keys}/recovery.agekey")

      # ---- the packaged broker writes the vault, the packaged helper backs it up
      set_probe("probe-value-one")
      assert get_probe() == "probe-value-one"
      machine.succeed("systemctl reset-failed " + " ".join(units))
      machine.succeed("systemctl start " + " ".join(units))
      for unit in units:
          machine.wait_for_unit(unit)
      first = wait_healthy()
      assert mirror_head() == first

      check_protected_files()
      written = json.loads(machine.succeed(f"cat {config}"))
      assert written["identity"] == f"{keys}/recovery.agekey"
      assert written["recipient"] == machine.succeed(f"age-keygen -y {keys}/recovery.agekey").strip()
      assert written["vault_uid"] == int(machine.succeed("id -u sudo-secretspec"))
      machine.fail(f"grep -q AGE-SECRET-KEY {config}")
      machine.fail("grep -Rqs AGE-SECRET-KEY /etc/static /etc/systemd/system")
      machine.succeed(f"cmp {helper} /etc/sudo-secretspec-test/backup.py")
      assert helper in machine.succeed("systemctl show -p ExecStart sudo-secretspec-backup.service")

      machine.succeed(f"su mirror -c '{mirror} show main:vault.tar.age' > /tmp/snapshot.age")
      assert machine.succeed("head -c 21 /tmp/snapshot.age") == "age-encryption.org/v1"
      machine.fail("grep -aq probe-value-one /tmp/snapshot.age")

      # ---- the public client ------------------------------------------------
      public = json.loads(machine.succeed("su dann -c 'sudo-secretspec backup status'"))
      assert public["commit"] == first, public
      assert "fingerprint" not in public, public
      machine.wait_until_succeeds("sudo-secretspec backup run", timeout=120)
      # Running a backup needs authentication: no NOPASSWD grant covers it.
      machine.fail("su dann -c 'sudo-secretspec backup run' < /dev/null")

      # ---- change detection --------------------------------------------------
      # One mutation may be captured in more than one snapshot, so later checks
      # assert that a commit reached the mirror, not that it is still the tip.
      def check_mirrored(commit: str) -> None:
          machine.succeed(f"su mirror -c '{mirror} merge-base --is-ancestor {commit} main'")


      set_probe("probe-value-two")
      second = wait_healthy(first)
      check_mirrored(second)

      # ---- mirror outage: capture continues, replication recovers ------------
      machine.succeed("systemctl stop sshd.service")
      before_outage = mirror_head()
      set_probe("probe-value-three")
      machine.wait_until_succeeds(
          f"jq -e --arg old {before_outage} "
          f"'.commit != $old and .capture_error == null and .mirror_error == \"MIRROR_FAILED\"' {health}",
          timeout=180,
      )
      assert mirror_head() == before_outage
      machine.succeed("systemctl start sshd.service")
      machine.wait_for_open_port(22)
      machine.wait_until_succeeds("sudo-secretspec backup run", timeout=120)
      third = wait_healthy(before_outage)
      check_mirrored(third)

      # ---- isolated restore -------------------------------------------------
      for commit, value, destination in [
          (first, "probe-value-one", "/root/restored-first"),
          (third, "probe-value-three", "/root/restored-third"),
      ]:
          machine.succeed(f"sudo-secretspec backup restore {commit} {destination}")
          machine.succeed(f"grep -aq {value} {destination}/secrets.db")
          owner = machine.succeed(f"stat -c %U {destination}/secrets.db").strip()
          assert owner == "sudo-secretspec", owner
      machine.fail(f"sudo-secretspec backup restore {first} /root/restored-third")
      machine.fail(f"sudo-secretspec backup restore {first} /var/lib/sudo-secretspec/restored")
      machine.fail("test -e /var/lib/sudo-secretspec/restored")
      assert get_probe() == "probe-value-three"

      # ---- reboot ------------------------------------------------------------
      # Reading the probe above appended to the audit ledger, so let that settle.
      machine.wait_until_succeeds("sudo-secretspec backup run", timeout=120)
      before_reboot = wait_healthy()
      machine.shutdown()
      machine.start()
      machine.wait_for_unit("multi-user.target")
      for unit in units:
          machine.wait_for_unit(unit)
      machine.wait_for_unit("sshd.service")
      machine.wait_for_open_port(22)
      machine.wait_until_succeeds(f"test -f {health}", timeout=120)
      check_protected_files()
      set_probe("probe-value-four")
      fourth = wait_healthy(before_reboot)
      check_mirrored(fourth)
      check_mirrored(before_reboot)
      machine.succeed("su dann -c 'sudo-secretspec backup status'")

      # ---- disabling removes the service, never keys or history --------------
      machine.succeed(
          "/run/current-system/specialisation/backup-disabled/bin/switch-to-configuration test"
      )
      machine.fail("systemctl is-active sudo-secretspec-backup.service")
      machine.fail(f"test -e {config}")
      machine.succeed(f"test -f {keys}/recovery.agekey")
      machine.succeed(f"test -d {state}/history/.git")
      assert get_probe() == "probe-value-four"
    '';
}
