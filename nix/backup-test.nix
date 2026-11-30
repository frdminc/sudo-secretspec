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
        # The mirror is this same machine, so every push opens and closes a
        # login session. Keep that user's manager running: one that is exiting
        # while `switch-to-configuration` reloads user units fails the switch.
        linger = true;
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
      # The compact format (0.21.1-sudo.11+) on a host with full-format history.
      specialisation.backup-compact.configuration = {
        services.sudo-secretspec.backup.compact = {
          archive = "/var/lib/sudo-secretspec-backup/compact";
          remote = "mirror@localhost:/home/mirror/vault-compact.git";
        };
      };
      specialisation.backup-observer.configuration = {
        services.sudo-secretspec.backup.observer.enable = true;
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


      def switch_to(system: str) -> None:
          """Switch configurations; any non-zero status fails, with evidence."""
          # The switch tool names the failing step on stderr.
          status, output = machine.execute(f"{system}/bin/switch-to-configuration test 2>&1")
          print(output)
          if status != 0:
              for command in (
                  "systemctl --failed --no-pager --full",
                  "loginctl list-users",
                  "systemctl status --no-pager --full 'user@*' 'sudo-secretspec*'",
                  "journalctl -b --no-pager -p warning -n 80",
                  "journalctl -b --no-pager -n 120 -u 'user@*' -u 'sudo-secretspec*'",
              ):
                  print(f"$ {command}\n{machine.execute(command + ' 2>&1')[1]}")
          assert status == 0, f"switching to {system} failed with status {status}"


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

      # ---- deletion attribution is a second opt-in ---------------------------
      observer_unit = "sudo-secretspec-backup-observer.service"
      observer_state = f"{state}/observer"
      machine.fail(f"systemctl cat {observer_unit}")
      machine.fail("command -v sudo-secretspec-observer-benchmark")
      observer_files = "${cfg.backup.observer.package}/libexec/sudo-secretspec-backup"
      for name in ("observer.py", "observer_linux.py", "benchmark.py", "sudo-secretspec-fsobserve"):
          machine.succeed(f"test -f {observer_files}/{name}")


      def refused(reason: str) -> None:
          machine.wait_until_succeeds(f"systemctl is-failed {observer_unit}", timeout=120)
          status = machine.succeed(f"systemctl show -p ExecMainStatus --value {observer_unit}")
          assert status.strip() == "2", status
          record = json.loads(machine.succeed(f"cat {observer_state}/health.json"))
          assert record["errors"] == [reason], record


      base_system = machine.succeed("readlink -f /run/current-system").strip()
      # The switch reports the unit that refuses to start without a benchmark.
      machine.execute(
          "/run/current-system/specialisation/backup-observer/bin/switch-to-configuration test"
      )
      refused("benchmark_missing")
      # A short run exercises real attribution but never qualifies the host.
      machine.fail("sudo-secretspec-observer-benchmark --seconds 90")
      report = json.loads(machine.succeed(f"cat {observer_state}/benchmark.json"))
      assert report["attribution_proof"]["passed"], report
      assert report["errors"] == ["benchmark_too_short_for_acceptance"], report
      assert not report["passed"], report
      machine.succeed(f"systemctl reset-failed {observer_unit}")
      machine.succeed(f"systemctl start {observer_unit}")
      refused("benchmark_failed")

      # ---- a real qualification, then the active service ---------------------
      # The CPU limit is meaningless under software emulation, so a VM without
      # KVM records that this leg did not run; it must then be exercised on a
      # native x86_64 host.
      virtualisation = machine.execute("systemd-detect-virt")[1].strip()
      if virtualisation != "kvm":
          print(f"OBSERVER_ACTIVATION_SKIPPED virtualisation={virtualisation}")
      else:
          machine.succeed(f"systemctl reset-failed {observer_unit}")
          # The full ten minutes: the command itself fails unless it qualifies.
          machine.succeed("sudo-secretspec-observer-benchmark", timeout=900)
          report = json.loads(machine.succeed(f"cat {observer_state}/benchmark.json"))
          print("OBSERVER_QUALIFICATION " + json.dumps(report, sort_keys=True))
          assert report["passed"] and report["attribution_proof"]["passed"], report
          assert report["duration_seconds"] >= 600 and report["errors"] == [], report
          machine.succeed(f"systemctl start {observer_unit}")
          machine.wait_until_succeeds(
              "jq -e '.status == \"observing\" or .status == \"waiting_for_events\"' "
              f"{observer_state}/health.json",
              timeout=120,
          )
          machine.succeed(f"systemctl is-active {observer_unit}")
          # One short-lived process against the real vault; `exec` keeps the PID.
          probe = "${cfg.vault}/observer-probe"
          pid = int(machine.succeed(
              f"touch {probe} && sh -c 'echo $$; exec ${pkgs.coreutils}/bin/rm {probe}'"
          ).strip())
          select = f"select(.pid == {pid} and .event == \"unlink\")"
          incidents = f"{observer_state}/incidents.jsonl"
          machine.wait_until_succeeds(f"jq -e '{select}' {incidents}", timeout=60)
          record = json.loads(machine.succeed(f"jq -c '{select}' {incidents}"))
          assert record["uid"] == 0 and record["paths"] == [probe], record
          expected = machine.succeed("readlink -f ${pkgs.coreutils}/bin/rm").strip()
          assert record["executable"] == expected, record
          live = json.loads(machine.succeed(f"cat {observer_state}/health.json"))
          assert live["errors"] == [] and live["event_loss"] == 0, live
          machine.succeed(f"systemctl is-active {observer_unit}")
      switch_to(base_system)
      machine.fail(f"systemctl cat {observer_unit}")

      # ---- compact format: no implicit switch, then migrate and restore ------
      compact_system = f"{base_system}/specialisation/backup-compact"
      compact_archive = f"{state}/compact"
      compact_mirror = "git --git-dir=/home/mirror/vault-compact.git"
      compact_helper = f"${cfg.package.passthru.backupPython} -I {helper} --config {config}"
      fourth = wait_healthy()
      legacy_head = mirror_head()
      # Without a completed migration no configuration is written.
      machine.fail(f"{compact_system}/bin/switch-to-configuration test")
      machine.fail(f"test -e {config}")
      machine.fail(f"test -e {compact_archive}")
      machine.execute("systemctl reset-failed 'sudo-secretspec-backup*'")
      switch_to(base_system)
      wait_healthy()
      machine.succeed("systemctl stop sudo-secretspec-backup.service")
      machine.succeed(f"{compact_helper} compact-migrate {compact_archive}")
      machine.succeed(
          f"{compact_helper} compact-verify --archive {compact_archive} --source-repo {state}/history"
      )
      machine.succeed(
          "su mirror -c 'git init --quiet --bare --initial-branch=main /home/mirror/vault-compact.git' && "
          f"su mirror -c '{compact_mirror} config receive.denyDeletes true' && "
          f"su mirror -c '{compact_mirror} config receive.denyNonFastForwards true'"
      )
      switch_to(compact_system)
      machine.wait_until_succeeds(
          f"jq -e '.archive_format == \"compact\" and {healthy}' {health}", timeout=180
      )
      migrated = current_commit()
      set_probe("probe-value-compact")
      machine.wait_until_succeeds(
          f"jq -e --arg old {migrated} '{healthy} and .commit != $old' {health}", timeout=180
      )
      latest = current_commit()
      assert machine.succeed(
          f"su mirror -c '{compact_mirror} rev-parse refs/heads/main'"
      ).strip() == latest
      assert mirror_head() == legacy_head
      for commit, value, destination in [
          (first, "probe-value-one", "/root/restored-compact-first"),
          (latest, "probe-value-compact", "/root/restored-compact-latest"),
      ]:
          machine.succeed(f"sudo-secretspec backup restore {commit} {destination}")
          machine.succeed(f"grep -aq {value} {destination}/secrets.db")
      switch_to(base_system)
      set_probe("probe-value-four")
      wait_healthy()

      # ---- disabling removes the service, never keys or history --------------
      switch_to("/run/current-system/specialisation/backup-disabled")
      machine.fail("systemctl is-active sudo-secretspec-backup.service")
      machine.fail(f"test -e {config}")
      machine.succeed(f"test -f {keys}/recovery.agekey")
      machine.succeed(f"test -d {state}/history/.git")
      assert get_probe() == "probe-value-four"
    '';
}
