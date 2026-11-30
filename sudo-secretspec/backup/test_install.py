import ast
import contextlib
import datetime
import io
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import backup
import install
from test_backup import append_event, audit_fixture

REAL_GETEUID = os.geteuid


class RemoteSetupTests(unittest.TestCase):
    @patch('install.time.sleep')
    def test_observer_needs_fresh_launchd_health(self, sleep):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'health.json'
            path.write_text(json.dumps({'status': 'observing', 'errors': []}))
            install.verify_observer_health(path, None)
            with self.assertRaisesRegex(RuntimeError, 'fresh running health'):
                install.verify_observer_health(path, path.stat().st_mtime_ns)
            path.write_text(json.dumps({'status': 'failed', 'errors': ['permission_or_full_disk_access']}))
            with self.assertRaisesRegex(RuntimeError, 'launchd context'):
                install.verify_observer_health(path, None)

    def test_remote_setup_idempotency_and_forced_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            repo = home / 'repository with spaces.git'
            data = json.dumps(dict(repo=str(repo), recovery_key='synthetic-recovery-key\n',
                                   ssh_public='ssh-ed25519 synthetic-public-key fixture')).encode()
            env = dict(os.environ, HOME=tmp)
            for _ in range(2):
                r = subprocess.run([sys.executable, '-c', install.REMOTE_SETUP], input=data,
                                   capture_output=True, env=env)
                self.assertEqual(r.returncode, 0, r.stderr.decode())
                self.assertNotIn(b'synthetic-recovery-key', r.stdout + r.stderr)
            wrapper = home / '.config/sudo-secretspec-backup/git-only'
            ast.parse(wrapper.read_text())
            auth = (home / '.ssh/authorized_keys').read_text().splitlines()
            self.assertEqual(len(auth), 1)
            self.assertTrue(auth[0].startswith('restrict,command='))
            self.assertEqual(subprocess.check_output(['/usr/bin/git', '--git-dir', str(repo),
                    'config', 'receive.denyDeletes']).strip(), b'true')
            denied = subprocess.run([sys.executable, str(wrapper)], env=dict(env, SSH_ORIGINAL_COMMAND='rm -rf /'),
                                    capture_output=True)
            self.assertEqual(denied.returncode, 126)
            allowed = subprocess.run([sys.executable, str(wrapper)], input=b'', capture_output=True,
                      env=dict(env, SSH_ORIGINAL_COMMAND=shlex.join(['git-upload-pack', str(repo)])))
            # No client protocol arrives; Git can terminate unsuccessfully after
            # advertising refs. The wrapper must have allowed Git, not exit 126.
            self.assertNotEqual(allowed.returncode, 126)
            self.assertTrue(allowed.stdout)


ARGS = ['--operator', 'operator', '--remote-host', 'backup-host', '--remote-repo', '/srv/history.git']


def facts(mode, uid=0, gid=0):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


class Sandbox(unittest.TestCase):
    """A Linux host whose every installer path lives in a temporary directory."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'os-release').write_text('NAME="Debian GNU/Linux"\nID=debian\n')
        (self.root / 'systemd').mkdir()
        (self.root / 'home/.ssh').mkdir(parents=True)
        (self.root / 'home/.ssh/known_hosts').write_text('backup-host ssh-ed25519 fixture\n')
        for name in ('age', 'age-keygen'):
            (self.root / name).write_bytes(name.encode())
        self.linux = install.LINUX._replace(
            prefix=self.root / 'libexec', state=self.root / 'state', keys=self.root / 'keys',
            config=self.root / 'backup.json', vault=self.root / 'vault',
            health=self.root / 'run/sudo-secretspec-backup/status.json')
        self.patch('sys.platform', 'linux')
        for name, value in (('LINUX', self.linux), ('NIXOS_MARKERS', (str(self.root / 'nixos'),)),
                            ('OS_RELEASE', self.root / 'os-release'),
                            ('SYSTEMD_RUNTIME', self.root / 'systemd'),
                            ('SYSTEMD_DIR', self.root / 'units'),
                            ('TMPFILES_DIR', self.root / 'tmpfiles')):
            self.patch(name, value)
        self.geteuid = self.patch('os.geteuid', return_value=0)

    def patch(self, name, *args, **kwargs):
        patcher = patch('install.' + name, *args, **kwargs)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def refusal(self, argv):
        command = self.patch('command')
        directory = self.patch('directory')
        write = self.patch('write')
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as raised:
            install.main(argv)
        self.assertEqual(raised.exception.code, 2)
        for mock in (command, directory, write):
            mock.assert_not_called()
        return errors.getvalue()


class PlatformGateTests(Sandbox):
    def test_nixos_is_refused_with_module_guidance(self):
        (self.root / 'nixos').symlink_to(self.root / 'dangling-system-profile')
        for argv in (ARGS, []):
            self.assertIn('services.sudo-secretspec.backup', self.refusal(argv))

    def test_other_distributions_and_non_systemd_hosts_are_refused(self):
        (self.root / 'os-release').write_text('ID="fedora"\nID_LIKE=debian\n')
        self.assertIn('Debian and Ubuntu only', self.refusal(ARGS))
        (self.root / 'os-release').write_text('ID="ubuntu"\n')
        self.assertIsNone(install.linux_unsupported_reason())
        (self.root / 'systemd').rmdir()
        self.assertIn('systemd', self.refusal(ARGS))

    def test_other_platforms_are_refused(self):
        self.patch('sys.platform', 'freebsd15')
        self.assertIn('macOS, Debian, and Ubuntu', self.refusal(ARGS))

    def test_unprivileged_linux_setup_is_refused(self):
        self.patch('os.geteuid', return_value=1000)
        self.assertIn('sudo-ask', self.refusal(ARGS))


class ProtectionTests(Sandbox):
    def check(self, entries):
        def lstat(path):
            if str(path) in entries:
                return entries[str(path)]
            raise FileNotFoundError(path)
        with patch('install.os.lstat', lstat):
            install.require_protected('/etc/parent/leaf')

    def test_protected_chain_and_missing_tail_are_accepted(self):
        directory = facts(stat.S_IFDIR | 0o755)
        self.check({'/': directory, '/etc': directory})
        self.check({'/': directory, '/etc': directory, '/etc/parent': directory,
                    '/etc/parent/leaf': facts(stat.S_IFREG | 0o600)})

    def test_unsafe_components_are_refused(self):
        directory = facts(stat.S_IFDIR | 0o755)
        for unsafe in (facts(stat.S_IFDIR | 0o775), facts(stat.S_IFDIR | 0o757),
                       facts(stat.S_IFDIR | 0o755, uid=1000), facts(stat.S_IFLNK | 0o777),
                       facts(stat.S_IFREG | 0o644)):
            with self.assertRaisesRegex(RuntimeError, 'unprotected'):
                self.check({'/': directory, '/etc': directory, '/etc/parent': unsafe,
                            '/etc/parent/leaf': directory})

    @unittest.skipIf(sys.version_info < (3, 11), 'tomllib requires Python 3.11')
    def test_boundary_must_use_default_layout_and_vault_owner(self):
        config = self.root / 'broker.toml'
        vault = self.linux.vault
        vault.mkdir(mode=0o700)
        os.chmod(vault, 0o700)
        owner = vault.lstat()
        self.patch('BROKER_CONFIG', config)
        self.patch('require_protected')
        account = self.patch('pwd.getpwnam')
        account.return_value = SimpleNamespace(pw_uid=owner.st_uid, pw_gid=owner.st_gid)
        with self.assertRaisesRegex(RuntimeError, 'install the sudo-secretspec boundary'):
            install.check_linux_boundary()
        good = 'vault = "%s"\nservice_user = "sudo-secretspec"\n' % vault
        config.write_text(good)
        install.check_linux_boundary()
        for bad in (good.replace(str(vault), '/var/lib/custom'),
                    good.replace('"sudo-secretspec"', '"other"')):
            config.write_text(bad)
            with self.assertRaisesRegex(RuntimeError, 'only the default vault'):
                install.check_linux_boundary()
        config.write_text(good)
        os.chmod(vault, 0o750)
        with self.assertRaisesRegex(RuntimeError, 'ownership or mode'):
            install.check_linux_boundary()
        os.chmod(vault, 0o700)
        account.return_value = SimpleNamespace(pw_uid=owner.st_uid + 1, pw_gid=owner.st_gid)
        with self.assertRaisesRegex(RuntimeError, 'ownership or mode'):
            install.check_linux_boundary()
        account.side_effect = KeyError
        with self.assertRaisesRegex(RuntimeError, 'is missing'):
            install.check_linux_boundary()

    def test_missing_known_hosts_stops_before_any_change(self):
        self.patch('LINUX_PROGRAMS', ())
        self.patch('require_protected')
        self.patch('check_linux_boundary')
        user = SimpleNamespace(pw_dir=str(self.root / 'nobody'))
        with self.assertRaisesRegex(RuntimeError, 'known_hosts'):
            install.linux_preflight(user, str(self.root / 'age'), str(self.root / 'age-keygen'))
        with self.assertRaisesRegex(RuntimeError, 'apt install'):
            install.linux_preflight(user, str(self.root / 'absent'), str(self.root / 'age-keygen'))


class HealthTests(unittest.TestCase):
    def test_activation_needs_fresh_clean_mirrored_health_and_active_unit(self):
        since = datetime.datetime.now(datetime.timezone.utc)
        new = (since + datetime.timedelta(seconds=1)).isoformat()
        old = (since - datetime.timedelta(seconds=1)).isoformat()
        good = dict(last_check_at=new, last_mirror_at=new, capture_error=None,
                    mirror_error=None, commit='a' * 40, mirrored_commit='a' * 40)
        with tempfile.TemporaryDirectory() as tmp, patch('install.time.sleep'), \
                patch('install.subprocess.run', return_value=SimpleNamespace(returncode=0)) as run:
            path = Path(tmp) / 'status.json'
            with self.assertRaisesRegex(RuntimeError, 'remains enabled'):
                install.verify_backup_health(path, since, attempts=2)
            path.write_text(json.dumps(good))
            install.verify_backup_health(path, since, attempts=1)
            for change in (dict(last_check_at=old), dict(last_mirror_at=old),
                           dict(last_mirror_at=None), dict(capture_error='VAULT_MISSING'),
                           dict(mirror_error='MIRROR_FAILED'), dict(mirrored_commit='b' * 40),
                           dict(commit=None, mirrored_commit=None)):
                path.write_text(json.dumps(dict(good, **change)))
                with self.assertRaises(RuntimeError, msg=change):
                    install.verify_backup_health(path, since, attempts=1)
            path.write_text('[]')
            with self.assertRaises(RuntimeError):
                install.verify_backup_health(path, since, attempts=1)
            path.write_text(json.dumps(good))
            run.return_value = SimpleNamespace(returncode=3)
            with self.assertRaises(RuntimeError):
                install.verify_backup_health(path, since, attempts=1)


class InstallFlowTests(Sandbox):
    """Runs main() end to end with every external effect replaced."""

    def prepare(self):
        self.commands, self.writes, self.payloads = [], {}, []
        self.found = {'unused': True, 'recovery_key': False}
        self.unreadable_mirror = False

        def command(argv, data=None, timeout=60):
            self.commands.append(argv)
            name = Path(argv[0]).name
            if name == 'age-keygen':
                if argv[1] == '-o':
                    Path(argv[2]).write_bytes(b'synthetic-recovery-key\n')
                return b'age1synthetic\n'
            if name == 'ssh-keygen':
                if '-t' in argv:
                    key = Path(argv[argv.index('-f') + 1])
                    key.write_bytes(b'synthetic-private')
                    Path(str(key) + '.pub').write_text('ssh-ed25519 synthetic comment\n')
                return b'ssh-ed25519 synthetic\n'
            if name == 'sudo':
                if not data:
                    return b'remote-key'
                payload = json.loads(data)
                self.payloads.append(payload)
                if payload.get('check_only'):
                    return json.dumps(self.found).encode()
                return json.dumps({'identity': '/home/operator/key'}).encode()
            if name == 'env' and self.unreadable_mirror:
                raise RuntimeError('env exited 128')
            if name == 'age':
                if argv[1] == '-r':
                    self.challenge = data
                    return b'encrypted'
                return self.challenge
            return b''

        def write(path, data, mode=0o600):
            self.writes[str(path)] = (data, mode)
            if self.root in path.parents:
                path.write_bytes(data)

        def directory(path, mode=0o700):
            if self.root in path.parents:
                path.mkdir(parents=True, exist_ok=True)

        self.patch('command', command)
        self.patch('write', write)
        self.patch('directory', directory)
        self.patch('validate_key')
        self.patch('pwd.getpwnam', return_value=SimpleNamespace(
            pw_uid=900, pw_gid=901, pw_dir=str(self.root / 'home')))

    def run_main(self, argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            install.main(argv)
        return json.loads(output.getvalue().splitlines()[-1])

    def prepare_linux(self):
        self.prepare()
        self.patch('LINUX_PROGRAMS', ())
        self.patch('require_protected')
        self.patch('check_linux_boundary')
        return ARGS + ['--age', str(self.root / 'age'),
                       '--age-keygen', str(self.root / 'age-keygen')]

    def systemd_commands(self):
        return [argv[1:] for argv in self.commands if Path(argv[0]).name.startswith('systemd')
                or Path(argv[0]).name == 'systemctl']

    def test_linux_install_without_activation(self):
        argv = self.prepare_linux()
        verify = self.patch('verify_backup_health')
        # An offline recovery acknowledgement must survive a service upgrade.
        self.linux.config.write_text(json.dumps({'audit_anchor': '/root/anchor.json'}))
        result = self.run_main(argv)
        self.assertFalse(result['activated'])
        config, mode = self.writes[str(self.linux.config)]
        self.assertEqual(mode, 0o600)
        config = json.loads(config)
        self.assertEqual(config['vault'], str(self.linux.vault))
        self.assertEqual(config['state'], str(self.linux.state))
        self.assertEqual(config['health_file'], str(self.linux.health))
        self.assertEqual(config['age'], str(self.linux.prefix / 'age'))
        self.assertEqual((config['vault_uid'], config['vault_gid']), (900, 901))
        self.assertEqual(config['audit_anchor'], '/root/anchor.json')
        self.assertIn('StrictHostKeyChecking=yes', config['ssh_command'])
        self.assertNotIn('notify_argv', config)
        installed = {Path(p).name for p in self.writes if Path(p).parent == self.linux.prefix}
        self.assertEqual(installed, {'backup.py', 'observer.py', 'observer_linux.py',
                                     'benchmark.py', 'age', 'age-keygen'})
        # Installing never activates attribution.
        self.assertNotIn(str(self.root / 'units' / install.OBSERVER_UNIT), self.writes)
        unit, mode = self.writes[str(self.root / 'units' / install.UNIT)]
        self.assertEqual(mode, 0o644)
        self.assertIn('ExecStart=/usr/bin/python3 -I %s --config %s watch\n'
                      % (self.linux.prefix / 'backup.py', self.linux.config), unit.decode())
        for line in ('RuntimeDirectory=sudo-secretspec-backup', 'RuntimeDirectoryPreserve=yes',
                     'RuntimeDirectoryMode=0755', 'UMask=0077', 'Restart=always',
                     'WantedBy=multi-user.target'):
            self.assertIn(line + '\n', unit.decode())
        rule = self.root / 'tmpfiles' / install.TMPFILES
        self.assertEqual(self.writes[str(rule)], (
            ('d %s 0755 root root -\n' % self.linux.health.parent).encode(), 0o644))
        self.assertEqual(self.systemd_commands(), [['--create', str(rule)], ['daemon-reload']])
        verify.assert_not_called()

    def test_linux_activation_enables_then_verifies(self):
        argv = self.prepare_linux()
        verify = self.patch('verify_backup_health')
        self.assertTrue(self.run_main(argv + ['--activate'])['activated'])
        self.assertEqual(self.systemd_commands()[1:], [
            ['daemon-reload'], ['stop', install.UNIT], ['enable', install.UNIT],
            ['start', install.UNIT]])
        verify.assert_called_once()
        self.assertEqual(verify.call_args[0][0], self.linux.health)

    def test_linux_installs_packaged_tracer_without_activating_it(self):
        argv = self.prepare_linux()
        media = self.root / 'media'
        media.mkdir()
        for name in self.linux.helpers + (install.OBSERVER_PROGRAM,):
            (media / name).write_bytes(name.encode())
        self.patch('HERE', media)
        self.run_main(argv)
        self.assertEqual(self.writes[str(self.linux.prefix / install.OBSERVER_PROGRAM)],
                         (install.OBSERVER_PROGRAM.encode(), 0o755))
        self.assertNotIn(str(self.root / 'units' / install.OBSERVER_UNIT), self.writes)

    def test_linux_observer_opt_in_without_benchmark_changes_nothing(self):
        argv = self.prepare_linux()
        gate = self.patch('subprocess.run', return_value=SimpleNamespace(
            returncode=2, stdout=b'{"qualified": false, "reason": "benchmark_missing"}'))
        with self.assertRaisesRegex(RuntimeError, 'benchmark_missing'):
            self.run_main(argv + ['--enable-observer'])
        self.assertEqual((self.commands, self.writes), ([], {}))
        self.assertIn('gate', gate.call_args[0][0])

    def test_linux_observer_opt_in_installs_and_verifies_the_service(self):
        argv = self.prepare_linux()
        self.patch('require_observer_qualified')
        verify = self.patch('verify_observer_health')
        self.assertEqual(self.run_main(argv + ['--enable-observer'])['observer'], 'enabled')
        unit, mode = self.writes[str(self.root / 'units' / install.OBSERVER_UNIT)]
        self.assertEqual(mode, 0o644)
        self.assertIn('ExecStart=/usr/bin/python3 -I %s observe --state %s --vault %s\n' % (
            self.linux.prefix / 'observer.py', self.linux.state / 'observer', self.linux.vault),
            unit.decode())
        for line in ('RestartPreventExitStatus=2', 'KillMode=mixed', 'UMask=0077'):
            self.assertIn(line + '\n', unit.decode())
        self.assertEqual(self.systemd_commands()[-3:], [
            ['enable', install.OBSERVER_UNIT], ['restart', install.OBSERVER_UNIT],
            ['is-active', '--quiet', install.OBSERVER_UNIT]])
        verify.assert_called_once()

    def test_linux_observer_failed_activation_is_removed(self):
        argv = self.prepare_linux()
        self.patch('require_observer_qualified')
        self.patch('verify_observer_health', side_effect=RuntimeError('observer unavailable'))
        run = self.patch('subprocess.run')
        self.patch('write', lambda path, data, mode=0o600: (
            path.parent.mkdir(parents=True, exist_ok=True), path.write_bytes(data))
            if self.root in path.parents else None)
        with self.assertRaisesRegex(RuntimeError, 'observer unavailable'):
            self.run_main(argv + ['--enable-observer'])
        self.assertFalse((self.root / 'units' / install.OBSERVER_UNIT).exists())
        self.assertIn(['/usr/bin/systemctl', 'disable', '--now', install.OBSERVER_UNIT],
                      [call.args[0] for call in run.call_args_list])

    def test_macos_default_paths_are_unchanged(self):
        self.assertEqual([str(value) for value in install.MACOS[:6]], [
            '/usr/local/libexec/sudo-secretspec-backup', '/var/db/sudo-secretspec-backup',
            '/var/root/.config/sudo-secretspec-backup', '/usr/local/etc/sudo-secretspec-backup.json',
            '/var/db/sudo-secretspec', '/usr/local/var/run/sudo-secretspec-backup/status.json'])
        self.assertEqual(install.MACOS.service_user, '_sudo_secretspec')

    def test_macos_launchd_behaviour_is_unchanged(self):
        self.prepare()
        self.patch('sys.platform', 'darwin')
        # Never let a test touch an installed boundary on the machine running it.
        macos = install.MACOS._replace(
            prefix=self.root / 'libexec', state=self.root / 'state', keys=self.root / 'keys',
            config=self.root / 'backup.json')
        self.patch('MACOS', macos)
        activate = self.patch('activate')
        result = self.run_main(ARGS + ['--activate', '--age', str(self.root / 'age'),
                                       '--age-keygen', str(self.root / 'age-keygen')])
        self.assertTrue(result['activated'])
        config = json.loads(self.writes[str(macos.config)][0])
        self.assertEqual(config['vault'], '/var/db/sudo-secretspec')
        self.assertEqual(config['health_file'], '/usr/local/var/run/sudo-secretspec-backup/status.json')
        self.assertEqual(config['notify_argv'][0], '/bin/launchctl')
        for helper in ('backup.py', 'observer.py', 'benchmark.py'):
            self.assertIn(str(macos.prefix / helper), self.writes)
        label = 'com.djbclark.sudo-secretspec-backup'
        plist = plistlib.loads(self.writes['/Library/LaunchDaemons/%s.plist' % label][0])
        self.assertEqual(plist['ProgramArguments'], ['/usr/bin/python3', '-I',
                         str(macos.prefix / 'backup.py'), 'watch'])
        activate.assert_called_once()
        self.assertEqual(self.systemd_commands(), [])

TARGET = 'operator@backup-host:/srv/history.git'


class CompactSandbox(Sandbox):
    """Installer runs for each supported imperative platform, entirely synthetic."""

    prepare = InstallFlowTests.prepare
    run_main = InstallFlowTests.run_main
    systemd_commands = InstallFlowTests.systemd_commands

    def route(self, platform):
        """Return (arguments, layout) for a sandboxed Debian/Ubuntu or macOS host."""
        self.prepare()
        self.patch('LINUX_PROGRAMS', ())
        self.patch('require_protected')
        self.patch('check_linux_boundary')
        self.patch('verify_backup_health')
        self.patch('activate')
        self.patch('ARCHIVE_UNSUITABLE', (self.root / 'volatile',))
        self.patch('LAUNCHD_DIR', self.root / 'launchd')
        (self.root / 'launchd').mkdir(exist_ok=True)
        if platform == 'darwin':
            self.patch('sys.platform', 'darwin')
            layout = install.MACOS._replace(
                prefix=self.linux.prefix, state=self.linux.state, keys=self.linux.keys,
                config=self.linux.config, vault=self.linux.vault, health=self.linux.health)
            self.patch('MACOS', layout)
        else:
            layout = self.linux
        return ARGS + ['--age', str(self.root / 'age'),
                       '--age-keygen', str(self.root / 'age-keygen')], layout

    def test_read_only_system_roots_depend_on_the_platform(self):
        layout = self.route('darwin')[1]
        for path in ('/usr/local/ssb-archive-test', '/efi/ssb-archive-test'):
            with self.subTest(path):
                self.patch('ARCHIVE_UNSUITABLE', ())
                self.patch('sys.platform', 'linux')
                with self.assertRaisesRegex(RuntimeError, 'temporary or system directory'):
                    install.compact_destination(path, layout)
        self.patch('sys.platform', 'darwin')
        self.assertEqual(install.compact_destination('/usr/local/ssb-archive-test', layout),
                         Path('/usr/local/ssb-archive-test').resolve())

    def forget(self):
        self.commands.clear()
        self.writes.clear()
        self.payloads.clear()

    def programs(self):
        return [Path(argv[0]).name for argv in self.commands]

    def installed_config(self, layout):
        return json.loads(layout.config.read_text())

    def existing(self, layout, compact=True, **changes):
        """A configuration as an earlier installation (or migration) left it."""
        value = dict(vault=str(layout.vault), state=str(layout.state), identity='/offline/recovery.agekey',
                     recipient='age1original', age='/old/age', git='/usr/bin/git',
                     remote=TARGET, ssh_command='/usr/bin/ssh -p 2222 -i /custom/key',
                     health_file=str(layout.health), min_free_bytes=5, vault_uid=1, vault_gid=1,
                     expected_databases=['secrets.db'], audit_anchor='/root/anchor.json',
                     snapshot_memory_limit_bytes=12345)
        if compact:
            value.update(remote='operator@backup-host:/srv/original.git', compact_remote=TARGET,
                         compact_archive=str(layout.state / 'compact'), compact_push_batch_bytes=1000,
                         compact_memory_limit_bytes=2000, min_change_interval_seconds=1.5)
        value.update(changes)
        value = {key: item for key, item in value.items() if item is not None}
        layout.config.write_text(json.dumps(value))
        return value

    def assert_refused(self, argv, pattern, allowed=()):
        """A refusal names the reason and changes nothing, here or on the mirror."""
        self.forget()
        before = sorted((str(p), p.lstat().st_mtime_ns) for p in self.root.rglob('*'))
        with self.assertRaisesRegex(RuntimeError, pattern):
            self.run_main(argv)
        self.assertEqual(self.writes, {})
        self.assertEqual(sorted((str(p), p.lstat().st_mtime_ns) for p in self.root.rglob('*')), before)
        self.assertEqual([name for name in self.programs() if name not in allowed], [])
        self.assertTrue(all(payload.get('check_only') for payload in self.payloads))


class FreshCompactInstallTests(CompactSandbox):
    def test_fresh_compact_install_names_only_the_dedicated_archive_and_mirror(self):
        for platform in ('linux', 'darwin'):
            with self.subTest(platform=platform):
                self.setUp()
                argv, layout = self.route(platform)
                archive = layout.state / 'compact'
                result = self.run_main(argv + ['--compact-archive', str(archive) + '/', '--activate'])
                self.assertEqual((result['format'], result['existing_installation'],
                                  result['remote_key_decryption_verified']), ('compact', False, True))
                config = self.installed_config(layout)
                self.assertEqual(config['compact_archive'], str(archive))
                self.assertEqual(config['compact_remote'], TARGET)
                self.assertNotIn('remote', config)
                self.assertEqual(config['recipient'], 'age1synthetic')
                self.assertIn('StrictHostKeyChecking=yes', config['ssh_command'])
                # The mirror is checked before anything changes, then required to be new again.
                self.assertEqual([(p.get('check_only'), p['dedicated']) for p in self.payloads],
                                 [(True, True), (None, True)])
                self.assertEqual(self.programs()[0], 'sudo')
                # The helper creates the archive; the installer does not.
                self.assertFalse(archive.exists())

    def test_install_without_the_option_keeps_the_full_format(self):
        argv, layout = self.route('linux')
        result = self.run_main(argv)
        self.assertEqual(result['format'], 'full')
        config = self.installed_config(layout)
        self.assertEqual(config['remote'], TARGET)
        self.assertFalse({'compact_archive', 'compact_remote'} & set(config))
        self.assertEqual([p.get('dedicated') for p in self.payloads], [None])

    def test_unsuitable_destinations_and_mirrors_are_refused_before_changes(self):
        argv, layout = self.route('linux')
        layout.state.mkdir(mode=0o700)
        (self.root / 'occupied').mkdir(mode=0o700)
        (self.root / 'occupied/file').write_text('x')
        (self.root / 'open').mkdir()
        os.chmod(self.root / 'open', 0o755)
        (self.root / 'volatile').mkdir()
        cases = (('relative/compact', 'absolute'),
                 (str(self.root / 'a/../compact'), 'absolute'),
                 (str(layout.state), 'own directory'),
                 (str(self.root), 'own directory'),
                 (str(layout.state / 'history'), 'own directory'),
                 (str(layout.state / 'history/inner'), 'own directory'),
                 (str(layout.state / 'status.json'), 'own directory'),
                 (str(layout.state / 'deeper/compact'), 'own directory'),
                 (str(layout.vault / 'compact'), 'own directory'),
                 (str(layout.keys / 'compact'), 'own directory'),
                 (str(layout.prefix), 'own directory'),
                 (str(self.root / 'volatile/compact'), 'temporary or system'),
                 (str(self.root / 'missing/compact'), 'create the parent'),
                 (str(self.root / 'occupied'), 'empty owner-only'),
                 (str(self.root / 'occupied/file'), 'empty owner-only'),
                 (str(self.root / 'open'), 'empty owner-only'))
        for path, pattern in cases:
            with self.subTest(path=path):
                self.assert_refused(argv + ['--compact-archive', path], pattern)
        argv += ['--compact-archive', str(layout.state / 'compact')]
        self.found = {'unused': False, 'recovery_key': False}
        self.assert_refused(argv, 'new or empty bare', allowed=('sudo',))
        self.found = {'unused': True, 'recovery_key': True}
        self.assert_refused(argv, 'already holds a recovery key', allowed=('sudo',))
        self.found = {'unused': True, 'recovery_key': False}
        (layout.state / 'history').mkdir()
        self.assert_refused(argv, 'history exists')

    def test_full_install_never_replaces_a_compact_host(self):
        argv, layout = self.route('linux')
        layout.state.mkdir(mode=0o700)
        (layout.state / 'status.json').write_text(json.dumps({'archive_format': 'compact'}))
        self.assert_refused(argv, 'last wrote a compact archive')
        self.assert_refused(argv + ['--compact-archive', str(layout.state / 'compact')], 'history exists')


class RerunTests(CompactSandbox):
    def check_preserved(self, platform, compact):
        argv, layout = self.route(platform)
        prior = self.existing(layout, compact)
        options = [[]] + ([['--compact-archive', prior['compact_archive']]] if compact else [])
        for extra in options:
            self.forget()
            result = self.run_main(argv + extra + ['--activate'])
            self.assertEqual((result['format'], result['existing_installation'],
                              result['remote_key_decryption_verified']),
                             ('compact' if compact else 'full', True, False))
            config = self.installed_config(layout)
            refreshed = {'age', 'git', 'health_file', 'vault_uid', 'vault_gid'}
            added = {'notify_argv'} if platform == 'darwin' else set()
            self.assertEqual(set(config), set(prior) | added)
            self.assertEqual({k: config[k] for k in set(prior) - refreshed},
                             {k: prior[k] for k in set(prior) - refreshed})
            self.assertEqual(config['age'], str(layout.prefix / 'age'))
            # No key generation, key copy, remote provisioning or host key change.
            self.assertFalse({'age-keygen', 'ssh-keygen', 'sudo', 'age'} & set(self.programs()))
            self.assertFalse([p for p in self.writes if Path(p).parent == layout.keys])
            mirrors = [c for c in self.commands if Path(c[0]).name == 'env']
            self.assertEqual(len(mirrors), 1)
            self.assertIn('GIT_SSH_COMMAND=' + prior['ssh_command'], mirrors[0])
            self.assertEqual(mirrors[0][-4:], ['ls-remote', '--', TARGET, 'refs/heads/main'])

    def test_linux_compact_rerun_preserves_every_setting(self):
        self.check_preserved('linux', True)

    def test_macos_compact_rerun_preserves_every_setting(self):
        self.check_preserved('darwin', True)

    def test_linux_full_rerun_preserves_historical_access(self):
        self.check_preserved('linux', False)

    def test_macos_full_rerun_preserves_historical_access(self):
        self.check_preserved('darwin', False)

    def test_ambiguous_transitions_are_refused_before_changes(self):
        argv, layout = self.route('linux')
        archive = str(layout.state / 'compact')
        self.existing(layout, compact=False)
        self.assert_refused(argv + ['--compact-archive', archive], 'never changes the format')
        other = argv[:argv.index('--remote-repo') + 1] + ['/srv/other.git'] + argv[argv.index('--remote-repo') + 2:]
        self.assert_refused(other, 'never changes the mirror')
        self.existing(layout)
        self.assert_refused(other, 'never changes the mirror')
        self.assert_refused(argv + ['--compact-archive', str(layout.state / 'elsewhere')], 'never moves it')
        cases = ((dict(compact_remote='operator@backup-host:/srv/new.git'), 'never changes the mirror'),
                 (dict(remote=TARGET), 'different from remote'),
                 (dict(compact_remote=None), 'lacks its mirror|never changes the mirror'),
                 (dict(recipient=None), 'lacks its mirror or recipient'),
                 (dict(state='/elsewhere/state'), 'different state'),
                 (dict(vault='/elsewhere/vault'), 'different vault'),
                 (dict(compact_archive=str(layout.state / 'history')), 'own directory'),
                 (dict(compact_archive=7), 'absolute'),
                 (dict(compact_push_batch_bytes=0), 'invalid compact_push_batch_bytes'),
                 (dict(compact_memory_limit_bytes='1'), 'invalid compact_memory_limit_bytes'),
                 (dict(audit_batch_seconds=301), 'invalid audit_batch_seconds'),
                 (dict(audit_batch_seconds=True), 'invalid audit_batch_seconds'),
                 (dict(audit_batch_seconds=300, min_change_interval_seconds=1), 'cannot both be enabled'),
                 (dict(min_change_interval_seconds=-1), 'invalid min_change_interval_seconds'),
                 (dict(compact_archive=None), 'compact_remote without compact_archive'))
        for changes, pattern in cases:
            with self.subTest(changes=changes):
                self.existing(layout, **changes)
                self.assert_refused(argv, pattern)
        for text in ('not json', '[]'):
            layout.config.write_text(text)
            self.assert_refused(argv, 'not a JSON object')
        self.existing(layout)
        self.unreadable_mirror = True
        self.assert_refused(argv, 'nothing was changed', allowed=('env',))

    def test_macos_rerun_without_activate_does_not_restore_a_removed_daemon(self):
        argv, layout = self.route('darwin')
        self.existing(layout)
        daemon = self.root / 'launchd/com.djbclark.sudo-secretspec-backup.plist'
        self.assertFalse(self.run_main(argv)['activated'])
        self.assertNotIn(str(daemon), self.writes)
        daemon.write_text('installed')
        self.forget()
        self.run_main(argv)
        self.assertIn(str(daemon), self.writes)


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'age executables required')
class InstalledConfigurationRestoreTests(CompactSandbox):
    """The configuration each route writes captures, mirrors and restores real data.

    Only what stands for the outside world is substituted: the programs, the
    recovery key pair and a local bare repository in place of the SSH mirror.
    """

    def vault_fixture(self, vault):
        vault.mkdir(mode=0o700)
        (vault / 'secretspec.toml').write_text('[profiles.default]\nSYNTHETIC = {}\n')
        import sqlite3
        with contextlib.closing(sqlite3.connect(vault / 'secrets.db')) as db, db:
            db.execute('CREATE TABLE secrets (name TEXT, value BLOB)')
            db.execute("INSERT INTO secrets VALUES ('SYNTHETIC', x'00ff')")
        audit_fixture(vault / 'broker-audit.sqlite3')
        with contextlib.closing(sqlite3.connect(vault / 'broker-history.sqlite3')) as db, db:
            db.execute('CREATE TABLE history (v)')

    def usable(self, layout, mirror, identity, recipient):
        config = self.installed_config(layout)
        config.pop('notify_argv', None)
        for key in ('remote', 'compact_remote'):
            if key in config:
                self.assertEqual(config[key], TARGET)
                config[key] = str(mirror)
        config.update(age=shutil.which('age'), git=shutil.which('git'), identity=str(identity),
                      recipient=recipient, min_free_bytes=0)
        return config

    def round_trip(self, platform, compact):
        argv, layout = self.route(platform)
        self.root.joinpath('run').mkdir(exist_ok=True)
        extra = ['--compact-archive', str(layout.state / 'compact')] if compact else []
        self.run_main(argv + extra)
        layout.health.parent.mkdir(parents=True, exist_ok=True)
        (self.root / 'synthetic keys').mkdir(mode=0o700)
        identity = self.root / 'synthetic keys/identity'
        subprocess.run(['age-keygen', '-o', str(identity)], check=True, capture_output=True)
        recipient = subprocess.check_output(['age-keygen', '-y', str(identity)]).decode().strip()
        mirror = self.root / 'mirror.git'
        subprocess.run(['git', 'init', '-q', '--bare', '--initial-branch=main', str(mirror)], check=True)
        self.vault_fixture(layout.vault)
        original = (layout.vault / 'secretspec.toml').read_bytes()

        def capture():
            self.geteuid.side_effect = REAL_GETEUID
            try:
                config = self.usable(layout, mirror, identity, recipient)
                with patch.object(backup.syslog, 'syslog'), contextlib.redirect_stdout(io.StringIO()):
                    instance = backup.Backup(config)
                    self.assertTrue(instance.once(), instance.status)
                self.assertEqual(instance.status['mirrored_commit'], instance.status['commit'])
                return config, instance.status['commit']
            finally:
                self.geteuid.side_effect = None

        _, first = capture()
        self.assertEqual((layout.state / 'compact').is_dir(), compact)
        self.assertEqual((layout.state / 'history').is_dir(), not compact)
        # A rerun (a package upgrade) keeps earlier points restorable.
        self.run_main(argv)
        (layout.vault / 'secretspec.toml').write_text('# changed\n')
        append_event(layout.vault / 'broker-audit.sqlite3', 'attempt', '11111111-1111-4111-8111-111111111111')
        append_event(layout.vault / 'broker-audit.sqlite3', 'success', '11111111-1111-4111-8111-111111111111')
        config, second = capture()
        self.assertNotEqual(first, second)
        self.geteuid.side_effect = REAL_GETEUID
        for number, (commit, expected) in enumerate(((first, original), (second, b'# changed\n'))):
            destination = self.root / ('restored %d' % number)
            with contextlib.redirect_stdout(io.StringIO()):
                backup.restore_revision(config, commit, destination)
            self.assertEqual((destination / 'secretspec.toml').read_bytes(), expected)
        self.geteuid.side_effect = None

    def test_linux_compact(self):
        self.round_trip('linux', True)

    def test_macos_compact(self):
        self.round_trip('darwin', True)

    def test_linux_full(self):
        self.round_trip('linux', False)

    def test_macos_full(self):
        self.round_trip('darwin', False)


class DedicatedMirrorTests(unittest.TestCase):
    def remote(self, home, repo, **fields):
        data = json.dumps(dict(repo=str(repo), recovery_key='synthetic-recovery-key\n',
                               ssh_public='ssh-ed25519 synthetic-public-key fixture', **fields)).encode()
        return subprocess.run([sys.executable, '-c', install.REMOTE_SETUP], input=data,
                              capture_output=True, env=dict(os.environ, HOME=str(home)))

    def test_check_only_changes_nothing_and_history_is_never_adopted(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'home'
            home.mkdir()
            repo = Path(tmp) / 'compact mirror.git'

            def check():
                result = self.remote(home, repo, dedicated=True, check_only=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertFalse((home / '.config').exists() or (home / '.ssh').exists())
                return json.loads(result.stdout)

            self.assertEqual(check(), {'unused': True, 'recovery_key': False})
            self.assertFalse(repo.exists())
            repo.mkdir()
            self.assertFalse(check()['unused'])
            subprocess.run(['git', 'init', '-q', '--bare', str(repo)], check=True)
            self.assertTrue(check()['unused'])
            env = dict(os.environ, GIT_AUTHOR_NAME='f', GIT_AUTHOR_EMAIL='f@localhost',
                       GIT_COMMITTER_NAME='f', GIT_COMMITTER_EMAIL='f@localhost')
            git = ['git', '--git-dir', str(repo)]
            tree = subprocess.check_output(git + ['mktree'], input=b'', env=env).strip().decode()
            commit = subprocess.check_output(git + ['commit-tree', tree, '-m', 'old'], env=env).strip().decode()
            subprocess.run(git + ['update-ref', 'refs/heads/main', commit], check=True)
            self.assertFalse(check()['unused'])
            refused = self.remote(home, repo, dedicated=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b'new or empty bare', refused.stderr)
            self.assertFalse((home / '.config').exists() or (home / '.ssh').exists())
            # An interrupted first install leaves an empty mirror which a retry accepts.
            fresh = Path(tmp) / 'second.git'
            for _ in range(2):
                self.assertEqual(self.remote(home, fresh, dedicated=True).returncode, 0)


class ForcedCommandTests(unittest.TestCase):
    NAMES = ('history.git', 'history with spaces.git', "operator's history.git", 'history!.git')

    def setup_remote(self, home, repo):
        data = json.dumps(dict(repo=repo, recovery_key='synthetic-recovery-key\n',
                               ssh_public='ssh-ed25519 synthetic-public-key fixture')).encode()
        env = dict(os.environ, HOME=str(home))
        result = subprocess.run([sys.executable, '-c', install.REMOTE_SETUP], input=data,
                                capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return home / '.config/sudo-secretspec-backup/git-only', env

    def test_setup_disables_detached_maintenance_on_an_existing_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = str(Path(tmp) / 'mirror.git')
            subprocess.run(['git', 'init', '--bare', repo], check=True, capture_output=True)
            git = ['git', '-C', repo, 'config', '--local']
            for key in ('receive.autogc', 'maintenance.auto'):
                subprocess.run(git + [key, 'true'], check=True)
            self.setup_remote(Path(tmp), repo)
            for key in ('receive.autogc', 'maintenance.auto'):
                self.assertEqual(subprocess.check_output(git + ['--bool', key], text=True).strip(), 'false')

    def test_real_git_client_can_push_and_list_through_the_wrapper(self):
        # A stand-in for ssh and sshd: no network, but the command string is the
        # one the installed Git really sends.
        for name in self.NAMES + ('trailing-slash.git/',):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                repo = tmp + '/' + name
                wrapper, env = self.setup_remote(home, repo)
                ssh = home / 'fake-ssh.py'
                ssh.write_text('import os, sys\n'
                               'os.environ["SSH_ORIGINAL_COMMAND"] = sys.argv[-1]\n'
                               'os.execv(sys.executable, [sys.executable, %r])\n' % str(wrapper))
                env.update(GIT_SSH_COMMAND=shlex.join([sys.executable, str(ssh)]),
                           GIT_SSH_VARIANT='simple', GIT_CONFIG_NOSYSTEM='1',
                           GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME='fixture',
                           GIT_AUTHOR_EMAIL='fixture@localhost', GIT_COMMITTER_NAME='fixture',
                           GIT_COMMITTER_EMAIL='fixture@localhost')

                def git(*args):
                    result = subprocess.run(['/usr/bin/git', '-C', str(home / 'source'), *args],
                                            capture_output=True, env=env, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    return result.stdout

                subprocess.run(['/usr/bin/git', 'init', '-q', str(home / 'source')], check=True, env=env)
                git('commit', '-q', '--allow-empty', '-m', 'fixture')
                remote = 'operator@backup-host:' + repo
                git('push', '-q', remote, 'HEAD:refs/heads/main')
                listed = git('ls-remote', remote, 'refs/heads/main').split()
                self.assertEqual(listed[0], git('rev-parse', 'HEAD').strip())

    def test_only_the_exact_encodings_of_the_fixed_repository_are_allowed(self):
        for name in self.NAMES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                repo = tmp + '/' + name
                wrapper, env = self.setup_remote(Path(tmp), repo)
                quoted = "'" + repo.replace("'", "'\\''").replace('!', "'\\!'") + "'"

                def status(command):
                    child = dict(env)
                    child.pop('SSH_ORIGINAL_COMMAND', None)
                    if command is not None:
                        child['SSH_ORIGINAL_COMMAND'] = command
                    return subprocess.run([sys.executable, str(wrapper)], input=b'0000',
                                          capture_output=True, env=child, timeout=60)

                for verb in ('git-upload-pack', 'git-receive-pack'):
                    for command in (verb + ' ' + quoted, shlex.join([verb, repo])):
                        allowed = status(command)
                        self.assertNotEqual(allowed.returncode, 126, command)
                        self.assertTrue(allowed.stdout, command)
                good = 'git-upload-pack ' + quoted
                refused = [None, '', 'git-upload-pack', good + ' --strict', good + ' ' + quoted,
                           'git-upload-pack --strict ' + quoted, good + ' ', ' ' + good,
                           good + '\n', good + '; id', good + ' && id', good.replace(' ', '  '),
                           good.replace(' ', '\n'), 'git upload-pack ' + quoted,
                           'git-upload-archive ' + quoted, '/usr/bin/' + good,
                           'git-upload-pack ' + shlex.quote(repo + '-other'),
                           'git-upload-pack ' + shlex.quote(repo + '/..'),
                           'git-upload-pack "' + repo + '"', 'git-upload-pack ' + quoted + "''",
                           "git-upload-pack '" + repo, good + 'x' * 100000]
                for command in refused:
                    result = status(command)
                    self.assertEqual(result.returncode, 126, repr(command)[:200])
                    self.assertEqual(result.stdout, b'')


if __name__ == '__main__':
    unittest.main()
