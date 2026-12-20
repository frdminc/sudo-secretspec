#!/usr/bin/python3
"""Explicit privileged installation; package installation never invokes this."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

HERE = Path(__file__).resolve().parent


class Layout(NamedTuple):
    prefix: Path
    state: Path
    keys: Path
    config: Path
    vault: Path
    health: Path
    service_user: str
    helpers: tuple


MACOS = Layout(
    prefix=Path('/usr/local/libexec/sudo-secretspec-backup'),
    state=Path('/var/db/sudo-secretspec-backup'),
    keys=Path('/var/root/.config/sudo-secretspec-backup'),
    config=Path('/usr/local/etc/sudo-secretspec-backup.json'),
    vault=Path('/var/db/sudo-secretspec'),
    health=Path('/usr/local/var/run/sudo-secretspec-backup/status.json'),
    service_user='_sudo_secretspec',
    helpers=('backup.py', 'observer.py', 'benchmark.py'))
# Debian and Ubuntu (0.21.1-sudo.10+).
LINUX = Layout(
    prefix=Path('/usr/libexec/sudo-secretspec-backup'),
    state=Path('/var/lib/sudo-secretspec-backup'),
    keys=Path('/root/.config/sudo-secretspec-backup'),
    config=Path('/etc/sudo-secretspec-backup.json'),
    vault=Path('/var/lib/sudo-secretspec'),
    health=Path('/run/sudo-secretspec-backup/status.json'),
    service_user='sudo-secretspec',
    helpers=('backup.py', 'observer.py', 'observer_linux.py', 'benchmark.py'))

NIXOS_MARKERS = ('/run/current-system', '/etc/NIXOS')
OS_RELEASE = Path('/etc/os-release')
SYSTEMD_RUNTIME = Path('/run/systemd/system')
SYSTEMD_DIR = Path('/etc/systemd/system')
LAUNCHD_DIR = Path('/Library/LaunchDaemons')
TMPFILES_DIR = Path('/etc/tmpfiles.d')
BROKER_CONFIG = Path('/etc/sudo-secretspec.toml')
UNIT = 'sudo-secretspec-backup.service'
TMPFILES = 'sudo-secretspec-backup.conf'
OBSERVER_UNIT = 'sudo-secretspec-backup-observer.service'
# The compiled kernel tracer, shipped beside the helpers by architecture-specific media.
OBSERVER_PROGRAM = 'sudo-secretspec-fsobserve'
# The kernel backend may take this long to attach after the service starts.
OBSERVER_STARTUP_ATTEMPTS = 100
LINUX_PROGRAMS = ('/usr/bin/git', '/usr/bin/ssh', '/usr/bin/ssh-keygen', '/usr/bin/sudo',
                  '/usr/bin/python3', '/usr/bin/systemctl', '/usr/bin/systemd-tmpfiles')
# A compact archive must not live somewhere volatile, or somewhere the Linux
# service sandbox makes read-only. Compared after resolving symlinks.
ARCHIVE_UNSUITABLE = tuple(map(Path, (
    '/tmp', '/var/tmp', '/private/tmp', '/private/var/tmp', '/run', '/private/var/run', '/dev', '/proc',
    '/sys', '/home', '/root', '/etc', '/usr/bin', '/usr/lib', '/usr/libexec', '/boot')))
# ProtectSystem=full also makes all of these read-only for the Linux service.
LINUX_READ_ONLY = tuple(map(Path, ('/usr', '/efi')))
# Names the backup helper uses inside its state directory.
STATE_NAMES = ('history', 'observer', 'logs', 'status.json', 'backup.lock', 'incidents.jsonl')

NIXOS_REFUSAL = ('imperative backup installation is not supported on NixOS: enable and configure '
                 'services.sudo-secretspec.backup in your NixOS configuration (the sudo-secretspec '
                 'NixOS module) and rebuild')


def command(argv, data=None, timeout=60):
    r = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if r.returncode:
        raise RuntimeError('%s exited %s' % (Path(argv[0]).name, r.returncode))
    return r.stdout


def activate(label, target):
    loaded = subprocess.run(['/bin/launchctl', 'print', 'system/' + label],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if loaded:
        command(['/bin/launchctl', 'bootout', 'system/' + label])
    # bootout returns before launchd finishes removing an old service. Bootstrap
    # may transiently return EIO during that interval; retry boundedly.
    for attempt in range(10):
        result = subprocess.run(['/bin/launchctl', 'bootstrap', 'system', str(target)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            return
        if result.returncode != 5 or attempt == 9:
            raise RuntimeError('launchctl bootstrap exited %s' % result.returncode)
        time.sleep(1)


def verify_observer_health(path, previous_mtime, attempts=10,
                           unavailable='observer unavailable in launchd context; check Full Disk Access and observer health'):
    # An interactive benchmark may inherit access that the service context lacks.
    # Require a fresh daemon health record before reporting activation success.
    time.sleep(2)
    for _ in range(attempts):
        if path.exists() and path.stat().st_mtime_ns != previous_mtime:
            report = json.loads(path.read_text())
            if report.get('errors') or report.get('status') in ('failed', 'unavailable', 'stopped', 'degraded'):
                raise RuntimeError(unavailable)
            if report.get('status') in ('observing', 'waiting_for_events'):
                return
        time.sleep(1)
    raise RuntimeError('observer did not publish fresh running health')


def write(path, data, mode=0o600):
    if path.is_symlink():
        raise RuntimeError('refusing symlink destination')
    fd, name = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, mode)
        os.chown(name, 0, 0)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def directory(path, mode=0o700):
    if path.is_symlink():
        raise RuntimeError('refusing symlink directory')
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def validate_key(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o077:
        raise RuntimeError('unsafe existing key')


def require_protected(path):
    """Every existing component must be root-owned, not writable by others, not a symlink.

    Components that do not exist yet are created later under a protected parent.
    """
    path = Path(path)
    for component in (*reversed(path.parents), path):
        try:
            info = os.lstat(component)
        except FileNotFoundError:
            return
        kind_ok = stat.S_ISDIR(info.st_mode) or (component == path and stat.S_ISREG(info.st_mode))
        if not kind_ok or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('unprotected path component: ' + str(component))


def within(path, root):
    return path == root or root in path.parents


def compact_destination(path, layout):
    """Validate a dedicated compact archive directory and resolve it (0.21.1-sudo.12+)."""
    raw = Path(path) if isinstance(path, str) else None
    if raw is None or not raw.is_absolute() or '..' in raw.parts or any(c in path for c in '\0\r\n'):
        raise RuntimeError('compact archive must be an absolute single-line path without ".."')
    # Whoever controls a link on the way could redirect the archive later.
    for component in (*reversed(raw.parents), raw):
        try:
            info = os.lstat(component)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(info.st_mode) and info.st_uid != 0:
            raise RuntimeError('unprotected path component: ' + str(component))
    resolved = raw.resolve()
    require_protected(resolved)
    unsuitable = ARCHIVE_UNSUITABLE + (LINUX_READ_ONLY if sys.platform.startswith('linux') else ())
    if any(within(resolved, root.resolve()) for root in unsuitable):
        raise RuntimeError('compact archive must not be in a temporary or system directory')
    state = layout.state.resolve()
    reserved = [item.resolve() for item in
                (layout.prefix, layout.keys, layout.config, layout.vault, layout.health.parent)]
    if (within(state, resolved)
            or any(within(resolved, item) or within(item, resolved) for item in reserved)
            or (state in resolved.parents and (resolved.parent != state or resolved.name in STATE_NAMES
                                               or resolved.name.startswith('.')))):
        raise RuntimeError('compact archive needs its own directory, separate from the vault, keys, '
                           'helpers and the original history')
    if resolved.parent != state and not resolved.parent.is_dir():
        raise RuntimeError('create the parent directory of the compact archive first, owned by root '
                           'and not writable by others')
    return resolved


SOURCE_ID_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')


def validate_source_id(value):
    """Return a validated strict backup source slug, or raise RuntimeError."""
    if (not isinstance(value, str) or '..' in value or value.endswith('.')
            or not SOURCE_ID_RE.fullmatch(value)):
        raise RuntimeError('source id must match [a-z0-9][a-z0-9._-]{0,63} without "..", '
                           'leading dot/dash/underscore, or trailing dot')
    return value


def read_configuration(config):
    """The previous configuration, and whether it describes an installation.

    A file holding only recovery metadata (such as `audit_anchor`) seeds a first install.
    """
    if not os.path.lexists(config):
        return {}, False
    validate_key(config)
    try:
        prior = json.loads(config.read_text())
    except ValueError:
        prior = None
    if not isinstance(prior, dict):
        raise RuntimeError('existing backup configuration is not a JSON object; repair it first')
    return prior, bool(prior.keys() & {'vault', 'state', 'identity', 'recipient', 'remote', 'ssh_command',
                                       'compact_archive', 'compact_remote', 'source_id'})


def check_rerun(prior, layout, target, compact_archive, source_id=None):
    """Accept only a rerun which keeps the installed method, paths, source and mirror.

    Returns the active mirror. Nothing is changed here.
    """
    for key in ('vault', 'state'):
        if prior.get(key, str(getattr(layout, key))) != str(getattr(layout, key)):
            raise RuntimeError('existing configuration uses a different %s directory; '
                               'the installer will not replace it' % key)
    if 'source_id' in prior:
        try:
            configured_source = validate_source_id(prior['source_id'])
        except RuntimeError:
            raise RuntimeError('invalid source_id in existing configuration') from None
        if source_id is None:
            raise RuntimeError(
                f'the configured source_id is {configured_source!r}; pass --source-id '
                f'{configured_source} on rerun (a rerun never changes or drops source_id)')
        if source_id != configured_source:
            raise RuntimeError('the requested source_id differs from the configured source_id; '
                               'a rerun never changes the source_id')
    elif source_id is not None:
        raise RuntimeError('existing configuration uses the legacy single-source layout; '
                           'a rerun never changes source_id (follow the migration steps in BACKUPS.md)')
    audit_window = prior.get('audit_batch_seconds', 0)
    if type(audit_window) is not int or not 0 <= audit_window <= 300:
        raise RuntimeError('invalid audit_batch_seconds in existing configuration')
    if audit_window and prior.get('min_change_interval_seconds', 0):
        raise RuntimeError('audit_batch_seconds and min_change_interval_seconds cannot both be enabled')
    compact = 'compact_archive' in prior
    if not compact:
        if compact_archive:
            raise RuntimeError('this host has a full-format backup and a rerun never changes the format; '
                               'omit --compact-archive and follow the migration steps in BACKUPS.md')
        if 'compact_remote' in prior:
            raise RuntimeError('existing configuration has compact_remote without compact_archive; '
                               'repair it first')
    else:
        archive = compact_destination(prior['compact_archive'], layout)
        if compact_archive and Path(compact_archive).resolve() != archive:
            raise RuntimeError('--compact-archive differs from the configured archive; '
                               'a rerun never moves it')
        for key, kinds, least in (('compact_push_batch_bytes', (int,), 1),
                                  ('compact_memory_limit_bytes', (int,), 1),
                                  ('min_change_interval_seconds', (int, float), 0)):
            if key in prior and (type(prior[key]) not in kinds or not prior[key] >= least):
                raise RuntimeError('invalid %s in existing configuration' % key)
        if prior.get('compact_remote') == prior.get('remote'):
            raise RuntimeError('compact configuration needs its own compact_remote, different from remote')
    mirror = prior.get('compact_remote' if compact else 'remote')
    if not mirror or not prior.get('recipient'):
        raise RuntimeError('existing configuration lacks its mirror or recipient; repair it first')
    if mirror != target:
        raise RuntimeError('the requested remote user, host or repository differs from the configured %s; '
                           'a rerun never changes the mirror'
                           % ('compact_remote' if compact else 'remote'))
    return mirror


def verify_existing_mirror(ssh_command, mirror):
    """Read the configured mirror with the installed restricted key. Changes nothing."""
    environment = ['GIT_CONFIG_NOSYSTEM=1', 'GIT_CONFIG_GLOBAL=/dev/null', 'GIT_TERMINAL_PROMPT=0']
    if ssh_command:
        environment.append('GIT_SSH_COMMAND=' + ssh_command)
    try:
        command(['/usr/bin/env', *environment, '/usr/bin/git', 'ls-remote', '--', mirror,
                 'refs/heads/main'])
    except (RuntimeError, subprocess.TimeoutExpired):
        raise RuntimeError('the configured mirror cannot be read with the installed key and pinned host '
                           'key; repair that access and rerun (nothing was changed)') from None


def os_release_id():
    for line in OS_RELEASE.read_text().splitlines():
        key, sep, value = line.partition('=')
        if sep and key == 'ID':
            return value.strip().strip('"\'')
    return None


def linux_unsupported_reason():
    try:
        distribution = os_release_id()
    except OSError:
        distribution = None
    if distribution not in ('debian', 'ubuntu'):
        return 'automated backup installation on Linux supports Debian and Ubuntu only'
    if not SYSTEMD_RUNTIME.is_dir():
        return 'automated backup installation on Linux requires a system booted with systemd'
    return None


def protected_program(path):
    """Resolve a program that will be copied into a root-executed location."""
    try:
        resolved = Path(path).resolve(strict=True)
    except FileNotFoundError:
        raise RuntimeError('missing program %s; apt install age git openssh-client' % path) from None
    require_protected(resolved)
    return str(resolved)


def check_linux_boundary():
    """The installed boundary must use the default layout this backup service protects."""
    try:
        import tomllib
    except ImportError:
        raise RuntimeError('Python 3.11 or newer is required') from None
    require_protected(BROKER_CONFIG)
    if not BROKER_CONFIG.is_file():
        raise RuntimeError('install the sudo-secretspec boundary before configuring backups')
    broker = tomllib.loads(BROKER_CONFIG.read_text())
    if broker.get('vault') != str(LINUX.vault) or broker.get('service_user') != LINUX.service_user:
        raise RuntimeError('automated backups support only the default vault %s and service user %s'
                           % (LINUX.vault, LINUX.service_user))
    try:
        account = pwd.getpwnam(LINUX.service_user)
        root = LINUX.vault.lstat()
    except (KeyError, FileNotFoundError):
        raise RuntimeError('service user or vault is missing; install the sudo-secretspec boundary first') from None
    if (account.pw_uid == 0 or not stat.S_ISDIR(root.st_mode) or root.st_mode & 0o077
            or (root.st_uid, root.st_gid) != (account.pw_uid, account.pw_gid)):
        raise RuntimeError('vault ownership or mode does not match the service user')


def linux_preflight(user, age, age_keygen):
    """Fail before creating keys, files, or anything on the remote host."""
    for program in LINUX_PROGRAMS:
        if not Path(program).exists():
            raise RuntimeError('missing program %s; apt install age git openssh-client sudo systemd python3'
                               % program)
    programs = protected_program(age), protected_program(age_keygen)
    check_linux_boundary()
    if not (Path(user.pw_dir) / '.ssh/known_hosts').is_file():
        raise RuntimeError('operator has no ~/.ssh/known_hosts; connect to the remote host once '
                           'and verify its host key before setup')
    for path in (LINUX.prefix, LINUX.state, LINUX.keys, LINUX.config, LINUX.health.parent,
                 SYSTEMD_DIR / UNIT, TMPFILES_DIR / TMPFILES):
        require_protected(path)
    return programs


def systemd_unit():
    helper = LINUX.prefix / 'backup.py'
    return '''[Unit]
Description=sudo-secretspec encrypted vault backups
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I %s --config %s watch
Restart=always
RestartSec=30
UMask=0077
RuntimeDirectory=%s
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
''' % (helper, LINUX.config, LINUX.health.parent.name)


def tmpfiles_rule():
    # /run is emptied at boot; recreate the public health parent even when the
    # service is not enabled, so an explicit "backup run" can publish health.
    return 'd %s 0755 root root -\n' % LINUX.health.parent


def install_systemd(activate_service):
    for parent in (SYSTEMD_DIR, TMPFILES_DIR):
        if not parent.exists():
            directory(parent, 0o755)
    rule = TMPFILES_DIR / TMPFILES
    write(rule, tmpfiles_rule().encode(), 0o644)
    command(['/usr/bin/systemd-tmpfiles', '--create', str(rule)])
    write(SYSTEMD_DIR / UNIT, systemd_unit().encode(), 0o644)
    command(['/usr/bin/systemctl', 'daemon-reload'])
    if activate_service:
        # Stop first so an older helper cannot supply the "fresh" health below.
        command(['/usr/bin/systemctl', 'stop', UNIT], timeout=180)
        started = datetime.datetime.now(datetime.timezone.utc)
        command(['/usr/bin/systemctl', 'enable', UNIT])
        command(['/usr/bin/systemctl', 'start', UNIT], timeout=180)
        verify_backup_health(LINUX.health, started)


def observer_unit():
    return '''[Unit]
Description=sudo-secretspec vault deletion attribution
After=local-fs.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I %s observe --state %s --vault %s
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=2
KillMode=mixed
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
''' % (LINUX.prefix / 'observer.py', LINUX.state / 'observer', LINUX.vault)


def require_observer_qualified():
    """Refuse opt-in, before any change, without a passing benchmark of these helpers.

    The media copies are byte-identical to the ones about to be installed, so
    their fingerprint is the one the service will check.
    """
    result = subprocess.run(['/usr/bin/python3', '-I', str(HERE / 'observer.py'), 'gate',
                             '--state', str(LINUX.state / 'observer')],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
    if result.returncode == 0:
        return
    try:
        reason = str(json.loads(result.stdout)['reason'])
    except (ValueError, KeyError, TypeError):
        reason = 'gate_failed'
    raise RuntimeError('deletion attribution is not qualified on this host (%s). Install without '
                       '--enable-observer, stop %s if present, run: sudo /usr/bin/python3 -I %s ; '
                       'then repeat setup with --enable-observer. The package must provide %s'
                       % (reason, OBSERVER_UNIT, LINUX.prefix / 'benchmark.py', OBSERVER_PROGRAM))


def install_observer():
    target = SYSTEMD_DIR / OBSERVER_UNIT
    health = LINUX.state / 'observer/health.json'
    previous_mtime = health.stat().st_mtime_ns if health.exists() else None
    write(target, observer_unit().encode(), 0o644)
    try:
        command(['/usr/bin/systemctl', 'daemon-reload'])
        command(['/usr/bin/systemctl', 'enable', OBSERVER_UNIT])
        command(['/usr/bin/systemctl', 'restart', OBSERVER_UNIT], timeout=180)
        unavailable = 'observer unavailable under systemd; inspect journalctl -u %s and %s' % (
            OBSERVER_UNIT, health)
        verify_observer_health(health, previous_mtime, OBSERVER_STARTUP_ATTEMPTS, unavailable)
        command(['/usr/bin/systemctl', 'is-active', '--quiet', OBSERVER_UNIT])
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        subprocess.run(['/usr/bin/systemctl', 'disable', '--now', OBSERVER_UNIT],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
        target.unlink(missing_ok=True)
        subprocess.run(['/usr/bin/systemctl', 'daemon-reload'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
        raise


def verify_backup_health(path, since, attempts=180):
    """Require a capture and a verified mirror made by the newly started service."""
    def fresh(value):
        try:
            return datetime.datetime.fromisoformat(value) >= since
        except (TypeError, ValueError):
            return False

    for _ in range(attempts):
        try:
            report = json.loads(path.read_text())
        except (OSError, ValueError):
            report = {}
        if not isinstance(report, dict):
            report = {}
        # Errors persisted by an earlier run clear only after a successful
        # retry, so keep waiting instead of failing on the first one seen.
        if (fresh(report.get('last_check_at')) and fresh(report.get('last_mirror_at'))
                and not report.get('capture_error') and not report.get('mirror_error')
                and report.get('commit') and report.get('commit') == report.get('mirrored_commit')
                and subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', UNIT]).returncode == 0):
            return
        time.sleep(1)
    raise RuntimeError('service did not report a fresh mirrored backup; it remains enabled and retries. '
                       'Inspect: journalctl -u %s and %s' % (UNIT, path))


REMOTE_SETUP = r'''
import ast,errno,fcntl,json,sys,os,pathlib,re,subprocess,shlex,stat,tempfile
SOURCE_ID_RE=re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
def valid_source_id(value):
    return (isinstance(value,str) and '..' not in value and not value.endswith('.')
            and SOURCE_ID_RE.fullmatch(value) is not None)
def git_quote(value):
    return "'"+value.replace("'","'\\''").replace('!',"'\\!'")+"'"
def auth_key_parts(entry):
    s=entry.strip()
    if not s or s.startswith('#'):
        return None,None
    def is_key_type(token):
        return token.startswith(('ssh-','ecdsa-sha2-','sk-ssh-','sk-ecdsa-sha2-'))
    first=s.split(None,1)[0]
    if is_key_type(first):
        parts=s.split()
        return (None,(parts[0],parts[1])) if len(parts)>=2 else (None,None)
    in_quote=False;escaped=False;j=0
    while j<len(s):
        ch=s[j]
        if escaped: escaped=False
        elif in_quote and ch=='\\': escaped=True
        elif ch=='"': in_quote=not in_quote
        elif not in_quote and ch.isspace(): break
        j+=1
    if in_quote: return None,None
    rest=s[j:].split()
    if len(rest)>=2 and is_key_type(rest[0]):
        return s[:j],(rest[0],rest[1])
    return None,None
def legacy_wrapper_repo(wrapper):
    if not wrapper.is_file() or wrapper.is_symlink():
        return None
    m=re.search(r'os\.execv\("/usr/bin/git", \["git",cmd\[4:\],(.+)\]\)\s*$',wrapper.read_text())
    if not m: return None
    try:
        value=ast.literal_eval(m.group(1))
    except (SyntaxError,ValueError):
        return None
    return value if isinstance(value,str) else None
def write_atomic(path,text,mode):
    if path.is_symlink(): raise SystemExit('refusing symlink destination')
    fd,name=tempfile.mkstemp(prefix='.'+path.name+'.',dir=str(path.parent))
    try:
        with os.fdopen(fd,'w') as f:
            f.write(text);f.flush();os.fsync(f.fileno())
        os.chmod(name,mode)
        os.replace(name,str(path))
    finally:
        if os.path.exists(name): os.unlink(name)
d=json.load(sys.stdin)
os.umask(0o077)
home=pathlib.Path.home()
source_id=d.get('source_id')
if source_id is not None and not valid_source_id(source_id):
    raise SystemExit('invalid source id')
raw_repo=d.get('repo')
if (not isinstance(raw_repo,str) or not raw_repo.startswith('/')
        or any(c in raw_repo for c in '\0\r\n')
        or '..' in pathlib.PurePosixPath(raw_repo).parts):
    raise SystemExit('invalid repository path')
repo=pathlib.Path(raw_repo)
keys=home/'.config/sudo-secretspec-backup'
sources_dir=keys/'sources'
source_dir=sources_dir/source_id if source_id is not None else keys
ssh=home/'.ssh'
auth=ssh/'authorized_keys'
checked_dirs=(home/'.config',keys,sources_dir,source_dir) if source_id is not None else (home/'.config',keys)
identity=source_dir/'recovery.agekey'
meta_path=source_dir/'repository.json' if source_id is not None else None
wrapper=source_dir/'git-only'
lock_path=keys/'.provision.lock'
def check_protected(path):
    resolved=os.path.realpath(str(path))
    for protected in (keys,ssh):
        base=os.path.realpath(str(protected))
        if resolved==base or resolved.startswith(base+os.sep):
            raise SystemExit('repository must be separate from backup keys and SSH configuration')
    return resolved
def inspect_state():
    if repo.is_symlink(): raise SystemExit('repository symlink refused')
    for p in checked_dirs:
        if p.is_symlink(): raise SystemExit('key directory symlink refused')
    if ssh.is_symlink() or auth.is_symlink(): raise SystemExit('SSH symlink refused')
    if lock_path.is_symlink(): raise SystemExit('refusing symlink provision lock')
    resolved=check_protected(repo)
    if identity.is_symlink() or wrapper.is_symlink() or (meta_path and meta_path.is_symlink()):
        raise SystemExit('refusing symlink destination')
    conflict=False
    mismatch=False
    if meta_path is not None and meta_path.exists():
        try:
            meta=json.loads(meta_path.read_text())
        except ValueError:
            raise SystemExit('invalid existing source metadata')
        if not isinstance(meta,dict) or not isinstance(meta.get('resolved_repo'),str):
            raise SystemExit('invalid existing source metadata')
        if meta['resolved_repo']!=resolved:
            mismatch=True
    if sources_dir.is_dir():
        for child in sources_dir.iterdir():
            if child.is_symlink(): raise SystemExit('source directory symlink refused')
            if not child.is_dir() or (source_id is not None and child.name==source_id):
                continue
            other_meta=child/'repository.json'
            if other_meta.is_symlink(): raise SystemExit('source metadata symlink refused')
            if other_meta.exists():
                try:
                    other=json.loads(other_meta.read_text())
                except ValueError:
                    raise SystemExit('invalid existing source metadata')
                if not isinstance(other,dict) or not isinstance(other.get('resolved_repo'),str):
                    raise SystemExit('invalid existing source metadata')
                if other['resolved_repo']==resolved:
                    conflict=True
    legacy_repo=legacy_wrapper_repo(keys/'git-only')
    if legacy_repo is not None:
        legacy_resolved=os.path.realpath(legacy_repo)
        if source_id is not None and legacy_resolved==resolved:
            conflict=True
        elif source_id is None and legacy_resolved!=resolved:
            mismatch=True
    if repo.is_dir() and (repo/'HEAD').is_file():
        owner=subprocess.run(['/usr/bin/git','--git-dir',str(repo),'config','--local','--get',
                              'sudo-secretspec.sourceid'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        if owner.returncode==0:
            recorded=owner.stdout.decode().strip()
            if source_id is None or recorded!=source_id:
                conflict=True
    is_unused=True
    if d.get('dedicated'):
        # A compact mirror never shares or adopts a repository which holds history.
        is_unused=not os.path.lexists(repo)
        if not is_unused and repo.is_dir() and not repo.is_symlink():
            r=subprocess.run(['/usr/bin/git','--git-dir',str(repo),'for-each-ref','--count=1'],
                             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            is_unused=r.returncode==0 and not r.stdout
        if conflict:
            is_unused=False
    return resolved,conflict,mismatch,is_unused
repo_resolved,repo_conflict,source_repo_mismatch,unused=inspect_state()
if d.get('check_only'):
    result={'unused':unused,'recovery_key':os.path.lexists(identity)}
    if repo_conflict: result['source_conflict']=True
    if source_repo_mismatch: result['source_repo_mismatch']=True
    print(json.dumps(result));sys.exit(0)
if source_repo_mismatch:
    raise SystemExit('existing source repository differs')
if repo_conflict:
    raise SystemExit('repository belongs to another backup source')
if d.get('dedicated') and not unused:
    raise SystemExit('compact mirror must be a new or empty bare repository')
wrapper_str=str(wrapper)
if any(c in wrapper_str for c in '"\r\n\\'):
    raise SystemExit('unsafe wrapper path')
ssh_public=d.get('ssh_public','')
if not isinstance(ssh_public,str) or '\n' in ssh_public.strip() or '\r' in ssh_public.strip():
    raise SystemExit('invalid SSH public key')
ssh_public=ssh_public.strip()
opts,new_key=auth_key_parts(ssh_public)
if opts is not None or new_key is None or len(ssh_public.split())<2:
    raise SystemExit('invalid SSH public key')
options='restrict,command="'+wrapper_str+'"'
line=options+' '+ssh_public+'\n'
keys.mkdir(parents=True,exist_ok=True,mode=0o700)
os.chmod(keys,0o700)
if lock_path.is_symlink(): raise SystemExit('refusing symlink provision lock')
try:
    lock_fd=os.open(lock_path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
except OSError as exc:
    if exc.errno==errno.ELOOP: raise SystemExit('refusing symlink provision lock')
    raise
locked=False
try:
    lock_stat=os.fstat(lock_fd)
    if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid!=os.getuid():
        raise SystemExit('unsafe provision lock')
    os.fchmod(lock_fd,0o600)
    fcntl.flock(lock_fd,fcntl.LOCK_EX)
    locked=True
    repo_resolved,repo_conflict,source_repo_mismatch,unused=inspect_state()
    if source_repo_mismatch:
        raise SystemExit('existing source repository differs')
    if repo_conflict:
        raise SystemExit('repository belongs to another backup source')
    if d.get('dedicated') and not unused:
        raise SystemExit('compact mirror must be a new or empty bare repository')
    old=auth.read_text() if auth.exists() else ''
    key_already_bound=False
    for existing_line in old.splitlines():
        existing_options,existing_key=auth_key_parts(existing_line)
        if existing_key==new_key:
            if existing_options!=options:
                raise SystemExit('SSH public key is already authorized with a different binding')
            key_already_bound=True
    if identity.exists():
        s=identity.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
            raise SystemExit('unsafe existing recovery key')
        if identity.read_text()!=d['recovery_key']: raise SystemExit('existing recovery key differs')
    if source_id is not None:
        sources_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
        os.chmod(sources_dir,0o700)
        source_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
        os.chmod(source_dir,0o700)
    if not identity.exists():
        fd=os.open(identity,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f: f.write(d['recovery_key'])
    if not repo.exists():
        subprocess.run(['/usr/bin/git','init','--bare',str(repo)],check=True,stdout=subprocess.DEVNULL)
    if repo.is_symlink(): raise SystemExit('repository symlink refused')
    repo_resolved=check_protected(repo)
    if meta_path is not None and not meta_path.exists():
        write_atomic(meta_path,json.dumps({'source_id':source_id,'repo':str(repo),
                                           'resolved_repo':repo_resolved},sort_keys=True)+'\n',0o600)
    subprocess.run(['/usr/bin/git','--git-dir',repo_resolved,'symbolic-ref','HEAD','refs/heads/main'],check=True)
    os.chmod(repo_resolved,0o700)
    # receive-pack can detach maintenance outside the sender's process group.
    settings=[('receive.denyDeletes','true'),('receive.denyNonFastForwards','true'),
              ('gc.auto','0'),('receive.autogc','false'),('maintenance.auto','false')]
    if source_id is not None:
        settings.append(('sudo-secretspec.sourceid',source_id))
    for k,v in settings:
        subprocess.run(['/usr/bin/git','--git-dir',repo_resolved,'config',k,v],check=True)
    # Accept exactly two encodings of each fixed command: Git always single-quotes
    # the path it sends, while shlex.join leaves a simple path bare. The path is
    # matched as configured in the remote URL. The received string is only a lookup key.
    allowed={}
    for verb in ('git-receive-pack','git-upload-pack'):
        for encoded in (shlex.join([verb,raw_repo]),verb+' '+git_quote(raw_repo)):
            allowed[encoded]=verb
    script='#!/usr/bin/python3\nimport os,sys\ncommands='+repr(allowed)+'\ncmd=commands.get(os.environ.get("SSH_ORIGINAL_COMMAND", ""))\nif not cmd: sys.exit(126)\nos.execv("/usr/bin/git", ["git",cmd[4:],'+repr(repo_resolved)+'])\n'
    write_atomic(wrapper,script,0o700)
    ssh.mkdir(exist_ok=True,mode=0o700)
    os.chmod(ssh,0o700)
    if not key_already_bound and line.strip() not in old.splitlines():
        new_text=old
        if old and not old.endswith('\n'):
            new_text+='\n'
        new_text+=line
        write_atomic(auth,new_text,0o600)
    elif auth.exists():
        os.chmod(auth,0o600)
finally:
    try:
        if locked: fcntl.flock(lock_fd,fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)
print(json.dumps({'identity':str(identity)}))
'''


def resolved_mirror_options(ssh):
    """Pin the operator's direct SSH destination for the root backup helper."""
    settings = [line.split(' ', 1) for line in command(
        ssh[:-1] + ['-G', ssh[-1]]).decode().splitlines() if ' ' in line]
    config = dict(settings)
    if any(config.get(key, 'none') != 'none' for key in ('proxycommand', 'proxyjump')):
        raise RuntimeError('use a directly reachable mirror host with --remote-user')
    host = config.get('hostname', '')
    port = config.get('port', '')
    alias = config.get('hostkeyalias')
    if (not re.fullmatch(r'[A-Za-z0-9_.:\[\]-]+', host)
            or not re.fullmatch(r'[0-9]{1,5}', port)
            or not 1 <= int(port) <= 65535
            or (alias and not re.fullmatch(r'[A-Za-z0-9_.:\[\]-]+', alias))):
        raise RuntimeError('cannot pin mirror hostname, port or host key alias from SSH configuration')
    options = ['-F', '/dev/null', '-o', 'HostName=' + host, '-p', port]
    if alias:
        options += ['-o', 'HostKeyAlias=' + alias]
    # Reuse only the operator's authentication files for bootstrap. Resolve
    # once, then connect without re-reading the operator's SSH configuration.
    bootstrap_options = options.copy()
    for setting, value in settings:
        if setting == 'identityfile' and value != 'none':
            bootstrap_options += ['-i', value]
        elif setting in ('identityfile', 'certificatefile'):
            bootstrap_options += ['-o', '%s=%s' % (setting, shlex.quote(value))]
    if config.get('identitiesonly') == 'yes':
        bootstrap_options += ['-o', 'IdentitiesOnly=yes']
    return options, bootstrap_options


def provision(user, prefix, state, keys, identity, repo, compact, ssh, remote_cmd, mirror_options,
              source_id=None):
    """First install only: create keys and the append-only mirror, and verify recovery.

    Returns the public recipient and the restricted SSH command used for replication.
    """
    if not identity.exists():
        command([str(prefix / 'age-keygen'), '-o', str(identity)])
    validate_key(identity)
    recipient = command([str(prefix / 'age-keygen'), '-y', str(identity)]).decode().strip()
    sshkey = keys / 'mirror_ed25519'
    comment = 'sudo-secretspec-backup:' + source_id if source_id is not None else 'sudo-secretspec-backup'
    if not sshkey.exists():
        command(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(sshkey),
                 '-C', comment])
    validate_key(sshkey)
    derived = command(['/usr/bin/ssh-keygen', '-y', '-f', str(sshkey)]).decode().split()
    if derived[:2] != Path(str(sshkey) + '.pub').read_text().split()[:2]:
        raise RuntimeError('SSH public key mismatch')
    payload = dict(repo=repo, recovery_key=identity.read_text(),
                   ssh_public=Path(str(sshkey) + '.pub').read_text())
    if compact:
        payload['dedicated'] = True
    if source_id is not None:
        payload['source_id'] = source_id
    print('Configuring remote append-only repository and protected recovery key', flush=True)
    remote_info = json.loads(command(ssh + [remote_cmd], json.dumps(payload).encode()))
    # Verify the independently stored key by actually decrypting a challenge
    # using the remote copy. Never display key bytes or put them in argv.
    remote_identity = remote_info['identity']
    remote_key = command(ssh + [shlex.join(['/bin/cat', remote_identity])])
    with tempfile.TemporaryDirectory(prefix='.key-test-', dir=state) as tmp:
        tmp = Path(tmp)
        key = tmp / 'remote.agekey'
        key.write_bytes(remote_key)
        challenge = os.urandom(32)
        encrypted = command([str(prefix / 'age'), '-r', recipient], challenge)
        for candidate in (identity, key):
            if command([str(prefix / 'age'), '-d', '-i', str(candidate)], encrypted) != challenge:
                raise RuntimeError('recovery key verification failed')
    print('Both recovery key copies passed the decryption challenge', flush=True)
    known = Path(user.pw_dir) / '.ssh/known_hosts'
    write(keys / 'known_hosts', known.read_bytes())
    ssh_command = shlex.join(['/usr/bin/ssh', *mirror_options, '-i', str(sshkey), '-o', 'IdentitiesOnly=yes',
         '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes',
         '-o', 'UserKnownHostsFile=' + str(keys / 'known_hosts')])
    return recipient, ssh_command


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(description=__doc__)
    linux = sys.platform.startswith('linux')
    # Give NixOS users the module guidance even when arguments are incomplete.
    if (linux and any(os.path.lexists(m) for m in NIXOS_MARKERS)
            and not {'-h', '--help'}.intersection(argv)):
        p.error(NIXOS_REFUSAL)
    p.add_argument('--operator', required=True)
    p.add_argument('--remote-host', required=True,
                   help='backup host or SSH alias; use --remote-user for the login')
    p.add_argument('--remote-user',
                   help='SSH login for the mirror (default: --operator); setup stores the recovery key '
                        'and adds the restricted replication key under this account')
    p.add_argument('--source-id',
                   help='namespace this source under ~/.config/sudo-secretspec-backup/sources/<id>/ on '
                        'the mirror account so multiple independent sources can share one --remote-user; '
                        'strict [a-z0-9][a-z0-9._-]{0,63} slug without "..", leading dot/dash/underscore, '
                        'or trailing dot')
    p.add_argument('--remote-repo', required=True)
    p.add_argument('--compact-archive', metavar='DIRECTORY',
                   help='(0.21.1-sudo.12+) recommended for a first install: keep compact backups in this '
                        'new dedicated directory, with --remote-repo naming a new, empty compact mirror. '
                        'A rerun keeps the installed format with or without this option')
    p.add_argument('--age')
    p.add_argument('--age-keygen')
    p.add_argument('--activate', action='store_true')
    p.add_argument('--enable-observer', action='store_true',
                   help='enable deletion attribution; only after benchmark.py passed on this host')
    args = p.parse_args(argv)
    if linux:
        reason = linux_unsupported_reason()
        if reason:
            p.error(reason)
    elif sys.platform != 'darwin':
        p.error('automated backup installation supports macOS, Debian, and Ubuntu only')
    if not args.remote_host or args.remote_host.startswith('-') or '@' in args.remote_host or any(
            c.isspace() for c in args.remote_host):
        p.error('remote host must be a hostname or configured SSH alias')
    remote_user = args.operator if args.remote_user is None else args.remote_user
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', remote_user):
        p.error('remote user must be a login name')
    if args.source_id is not None:
        try:
            validate_source_id(args.source_id)
        except RuntimeError as exc:
            p.error(str(exc))
    if (not args.remote_repo.startswith('/') or '\0' in args.remote_repo
            or '\n' in args.remote_repo or '\r' in args.remote_repo
            or '..' in Path(args.remote_repo).parts):
        p.error('remote repo must be an absolute single-line path without ".."')
    if os.geteuid() != 0:
        p.error('run this installer with sudo-ask')
    os.umask(0o077)
    user = pwd.getpwnam(args.operator)
    layout = LINUX if linux else MACOS
    prefix, state, keys, config = layout.prefix, layout.state, layout.keys, layout.config
    if linux:
        age, age_keygen = linux_preflight(user, args.age or '/usr/bin/age',
                                          args.age_keygen or '/usr/bin/age-keygen')
        if args.enable_observer:
            require_protected(SYSTEMD_DIR / OBSERVER_UNIT)
            require_protected(LINUX.state / 'observer')
            require_observer_qualified()
    else:
        age = args.age or shutil.which('age') or '/opt/homebrew/bin/age'
        age_keygen = args.age_keygen or shutil.which('age-keygen') or '/opt/homebrew/bin/age-keygen'
    # Every refusal about the requested format, paths or mirror happens here,
    # before anything on this host or the mirror changes.
    remote = remote_user + '@' + args.remote_host
    target = remote + ':' + args.remote_repo
    identity = keys / 'recovery.agekey'
    # Bootstrap uses the operator's existing SSH identity, not the broken vault.
    ssh = ['/usr/bin/sudo', '-u', args.operator, '/usr/bin/ssh', '-S', 'none', '-o', 'BatchMode=yes',
           '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes', remote]
    remote_cmd = shlex.join(['/usr/bin/python3', '-c', REMOTE_SETUP])
    prior, existing = read_configuration(config)
    mirror_options = []
    if not existing and args.remote_user is not None:
        mirror_options, bootstrap_options = resolved_mirror_options(ssh)
        ssh = ssh[:-1] + bootstrap_options + [remote]
    if existing:
        mirror = check_rerun(prior, layout, target, args.compact_archive, args.source_id)
        verify_existing_mirror(prior.get('ssh_command'), mirror)
    elif args.compact_archive:
        if os.path.lexists(state / 'history') or os.path.lexists(state / 'status.json'):
            raise RuntimeError('backup history exists here without its configuration; restore the '
                               'configuration or migrate as described in BACKUPS.md')
        archive = compact_destination(args.compact_archive, layout)
        if os.path.lexists(archive) and (not archive.is_dir() or archive.lstat().st_mode & 0o077
                                         or any(archive.iterdir())):
            raise RuntimeError('compact archive must not exist yet, or be an empty owner-only directory')
        check_payload = {'repo': args.remote_repo, 'dedicated': True, 'check_only': True}
        if args.source_id is not None:
            check_payload['source_id'] = args.source_id
        found = json.loads(command(ssh + [remote_cmd], json.dumps(check_payload).encode()))
        if found.get('source_repo_mismatch'):
            if args.source_id is not None:
                raise RuntimeError(
                    f'source {args.source_id!r} is already bound to a different remote repository')
            raise RuntimeError('the mirror account is already bound to a different remote repository')
        if found.get('source_conflict'):
            raise RuntimeError('the requested remote repository already belongs to another backup source')
        if not found.get('unused'):
            raise RuntimeError('compact mirror must be a new or empty bare repository')
        if found.get('recovery_key') and not identity.exists():
            if args.source_id is not None:
                raise RuntimeError(
                    f'the mirror account already holds a recovery key for source {args.source_id!r} '
                    'and this host has none; choose a unique --source-id or restore the matching '
                    'local recovery identity')
            raise RuntimeError('the mirror account already holds a recovery key and this host has none; '
                               'use --remote-user to select a dedicated account or --source-id to '
                               'isolate this source, or restore the matching local recovery identity')
    else:
        status = state / 'status.json'
        if status.exists() and json.loads(status.read_text()).get('archive_format') == 'compact':
            raise RuntimeError('this host last wrote a compact archive; restore its configuration '
                               'instead of installing the full format over it')
        check_payload = {'repo': args.remote_repo, 'check_only': True}
        if args.source_id is not None:
            check_payload['source_id'] = args.source_id
        found = json.loads(command(ssh + [remote_cmd], json.dumps(check_payload).encode()))
        if found.get('source_repo_mismatch'):
            if args.source_id is not None:
                raise RuntimeError(
                    f'source {args.source_id!r} is already bound to a different remote repository')
            raise RuntimeError('the mirror account is already bound to a different remote repository')
        if found.get('source_conflict'):
            raise RuntimeError('the requested remote repository already belongs to another backup source')
        if found.get('recovery_key') and not identity.exists():
            if args.source_id is not None:
                raise RuntimeError(
                    f'the mirror account already holds a recovery key for source {args.source_id!r} '
                    'and this host has none; choose a unique --source-id or restore the matching '
                    'local recovery identity')
            raise RuntimeError('the mirror account already holds a recovery key and this host has none; '
                               'use --remote-user to select a dedicated account or --source-id to '
                               'isolate this source, or restore the matching local recovery identity')
    compact = 'compact_archive' in prior if existing else bool(args.compact_archive)
    for path in (prefix, state, keys):
        directory(path)
    print('Installing protected helpers' + ('' if existing else ' and independent keys'), flush=True)
    for name in layout.helpers:
        write(prefix / name, (HERE / name).read_bytes(), 0o700)
    if linux and (HERE / OBSERVER_PROGRAM).is_file():
        # Installed for the benchmark; nothing runs it without --enable-observer.
        write(prefix / OBSERVER_PROGRAM, (HERE / OBSERVER_PROGRAM).read_bytes(), 0o755)
    write(prefix / 'age', Path(age).resolve().read_bytes(), 0o700)
    write(prefix / 'age-keygen', Path(age_keygen).resolve().read_bytes(), 0o700)
    if not existing:
        recipient, ssh_command = provision(user, prefix, state, keys, identity, args.remote_repo,
                                           compact, ssh, remote_cmd, mirror_options, args.source_id)
    health_dir = layout.health.parent
    if not linux:
        directory(Path('/usr/local/var'), 0o755)
        directory(Path('/usr/local/var/run'), 0o755)
    directory(health_dir, 0o755)
    vault_user = pwd.getpwnam(layout.service_user)
    defaults = dict(vault=str(layout.vault), state=str(state), identity=str(identity),
                    min_free_bytes=1024 ** 3,
                    expected_databases=['secrets.db','broker-audit.sqlite3','broker-history.sqlite3'])
    # Linux alerts go to syslog/journal only; there is no desktop notifier.
    if not linux:
        defaults['notify_argv'] = ['/bin/launchctl','asuser',str(user.pw_uid),'/usr/bin/sudo','-u',args.operator,
            '/usr/bin/osascript','-e','on run argv\ndisplay notification (item 1 of argv) with title "Vault backup"\nend run']
    if not existing:
        defaults.update(recipient=recipient, ssh_command=ssh_command)
        if args.source_id is not None:
            defaults['source_id'] = args.source_id
        if compact:
            defaults.update(compact_archive=os.path.normpath(args.compact_archive), compact_remote=target)
        else:
            defaults['remote'] = target
    # What the installer owns and refreshes on every run.
    managed = dict(age=str(prefix / 'age'), git='/usr/bin/git', health_file=str(layout.health),
                   vault_uid=vault_user.pw_uid, vault_gid=vault_user.pw_gid)
    # A rerun keeps every other setting, including the mirror, keys and format.
    # Explicit offline-recovery evidence (`audit_anchor`) survives the same way:
    # never derive or advance that acknowledgement from the live vault.
    cfg = {**defaults, **prior, **managed}
    write(config, (json.dumps(cfg, indent=2) + '\n').encode())
    summary = {'installed': True, 'activated': args.activate, 'remote_key_decryption_verified': not existing,
               'existing_installation': existing, 'format': 'compact' if compact else 'full'}
    if args.source_id is not None or 'source_id' in prior:
        summary['source_id'] = prior.get('source_id', args.source_id)
    if linux:
        install_systemd(args.activate)
        if args.enable_observer:
            install_observer()
        print(json.dumps({**summary, 'service': UNIT, 'observer': 'enabled' if args.enable_observer
                          else 'not enabled by this run: benchmark required'}))
        return
    logs = state / 'logs'
    directory(logs)
    label = 'com.djbclark.sudo-secretspec-backup'
    plist = dict(Label=label, ProgramArguments=['/usr/bin/python3', '-I', str(prefix / 'backup.py'), 'watch'],
                 RunAtLoad=True, KeepAlive=True, ThrottleInterval=30, Umask=0o077,
                 StandardOutPath=str(logs / 'backup.log'), StandardErrorPath=str(logs / 'backup-error.log'))
    daemon = LAUNCHD_DIR / (label + '.plist')
    # A launchd plist starts at the next boot, so a rerun without --activate
    # updates an installed one but never brings back a removed one.
    if args.activate or not existing or daemon.exists():
        write(daemon, plistlib.dumps(plist), 0o644)
        command(['/usr/bin/plutil', '-lint', str(daemon)])
    if args.activate:
        activate(label, daemon)
    if args.enable_observer:
        benchmark = state / 'observer/benchmark.json'
        validate_key(benchmark)
        report = json.loads(benchmark.read_text())
        if not (report.get('passed') and report.get('coverage_verified') and
                report.get('duration_seconds', 0) >= 600 and
                report.get('cpu_percent_one_core', 100) <= 1 and
                report.get('max_rss_bytes', 2**63) <= 100 * 1024**2):
            raise RuntimeError('observer benchmark/coverage gate has not passed')
        observer_label = label + '-observer'
        # Apple's /usr/bin/python3 is an xcode-select shim sharing a code
        # identity with other tools (TCC can attribute it to /usr/bin/git).
        # Launch the selected interpreter directly so FDA has a stable, honest
        # responsible identity. Discover it at install time, never pin a version.
        observer_python = str(Path(sys.executable).resolve())
        observer_plist = dict(plist, Label=observer_label,
            ProgramArguments=[observer_python, '-I', str(prefix / 'observer.py'), 'observe'],
            StandardOutPath=str(logs / 'observer.log'), StandardErrorPath=str(logs / 'observer-error.log'))
        observer_target = LAUNCHD_DIR / (observer_label + '.plist')
        write(observer_target, plistlib.dumps(observer_plist), 0o644)
        health = state / 'observer/health.json'
        previous_mtime = health.stat().st_mtime_ns if health.exists() else None
        activate(observer_label, observer_target)
        try:
            verify_observer_health(health, previous_mtime)
        except (RuntimeError, OSError, ValueError):
            subprocess.run(['/bin/launchctl', 'bootout', 'system/' + observer_label],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            observer_target.unlink()
            raise
    print(json.dumps({**summary, 'observer': 'enabled' if args.enable_observer
                      else 'not enabled: benchmark and Full Disk Access required'}))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # No exception payloads: external programs may include secret bytes.
        print('installation failed: ' + (str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__))
        raise SystemExit(1)
