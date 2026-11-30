"""Exercise the public tap command without touching the host package manager."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "packaging/homebrew/install-or-upgrade.sh"
TAP = "frdminc/sudo-secretspec"
FORMULA = TAP + "/sudo-secretspec"

FAKE_BREW = """#!/usr/bin/env python3
import json, os, pathlib, sys
env=os.environ
root=pathlib.Path(env['FIXTURE'])
rack=root/'Cellar/sudo-secretspec'
target=rack/'2.0'
args=sys.argv[1:]
with (root/'calls').open('a') as out:
    out.write(json.dumps(args)+'\\n')
def point(link, keg):
    link.parent.mkdir(parents=True,exist_ok=True)
    if link.is_symlink(): link.unlink()
    link.symlink_to(keg)
linked=root/'var/homebrew/linked/sudo-secretspec'
if args[0] in ('tap','trust'):
    pass
elif args[0] == '--repository':
    print(root/'tap')
elif args[0] == 'unlink':
    linked.unlink()
elif args[0] == 'link':
    newest=sorted(rack.iterdir())[-1]
    point(linked,newest); point(root/'opt/sudo-secretspec',newest)
elif args[0] == 'info':
    print(json.dumps({'formulae':[{'full_name':'frdminc/sudo-secretspec/sudo-secretspec',
                                  'versions':{'stable':'1.0' if env.get('STALE') and not (root/'refreshed').exists() else '2.0'},'revision':0,'pinned':False}]}))
elif args[0] == '--cellar':
    print(rack)
elif args[0] == '--prefix':
    print(root if len(args) == 1 else root/'opt/sudo-secretspec')
elif args[0] in ('install','upgrade'):
    assert env.get('HOMEBREW_NO_INSTALL_CLEANUP')=='1'
    if env.get('FAILED_POUR'): sys.exit(1)
    target.mkdir(parents=True)
    (target/'INSTALL_RECEIPT.json').write_text('{"source":{"tap":"frdminc/sudo-secretspec"}}')
    for rel,cli in [('bin/secretspec','secretspec'),('libexec/sudo-secretspec','sudo-secretspec')]:
        binary=target/rel
        binary.parent.mkdir()
        ver='broken' if env.get('BROKEN')==cli else '2.0'
        binary.write_text('#!/bin/sh\\necho '+cli+' '+ver+'\\n')
        binary.chmod(0o755)
    point(root/'opt/sudo-secretspec',target)
    if linked.is_symlink() or not (root/'bin/secretspec').exists(): point(linked,target)
    if env.get('LINK_FAILS'): sys.exit(1)
elif args[0] == 'cleanup':
    assert args==['cleanup','frdminc/sudo-secretspec/sudo-secretspec']
    if not env.get('RETAINED'):
        import shutil
        for keg in rack.iterdir():
            if keg!=target: shutil.rmtree(keg)
else:
    sys.exit(2)
"""

FAKE_GIT = """#!/usr/bin/env python3
import os, pathlib, sys
env=os.environ
root=pathlib.Path(env['FIXTURE'])
assert sys.argv[1:3]==['-C',str(root/'tap')]
args=sys.argv[3:]
if args[0]=='config':
    print(env.get('ORIGIN','https://github.com/frdminc/homebrew-sudo-secretspec'))
elif args[0]=='symbolic-ref':
    print(env.get('BRANCH','main'))
elif args[0]=='status':
    if env.get('DIRTY'): print(' M Formula/sudo-secretspec.rb')
elif args[0]=='fetch':
    sys.exit(1 if env.get('OFFLINE') else 0)
elif args[0]=='merge':
    assert '--ff-only' in args
    (root/'refreshed').touch()
elif args[0]=='rev-parse':
    print('local' if args[1]=='HEAD' and env.get('AHEAD') else 'published')
else:
    sys.exit('unexpected git '+' '.join(args))
"""

PLIST = """#!/usr/bin/env python3
import json, sys
assert sys.argv[1]=='-extract'
p=sys.argv[-1]
v=json.load(sys.stdin if p=='-' else open(p))
for k in sys.argv[2].split('.'):
    v=v[int(k) if isinstance(v,list) else k]
print(str(v).lower() if isinstance(v,bool) else v)
"""


@pytest.fixture()
def installation(tmp_path):
    commands = tmp_path / "commands"
    commands.mkdir()
    for name, source in [("brew", FAKE_BREW), ("git", FAKE_GIT), ("plutil", PLIST)]:
        if name == "plutil" and sys.platform == "darwin":
            continue
        p = commands / name
        p.write_text(source)
        p.chmod(0o755)
    # An inherited BASH_ENV can rewrite PATH before the mock runs. Expose
    # only fixture tools and isolate HOME as well as the executable search.
    (commands / "python3").symlink_to(sys.executable)
    (commands / "bash").symlink_to("/bin/bash")
    if sys.platform == "darwin":
        (commands / "plutil").symlink_to("/usr/bin/plutil")
    for tool in ("mkdir", "mv", "ln", "rm", "date"):
        (commands / tool).symlink_to(shutil.which(tool))
    return tmp_path, {
        "PATH": str(commands),
        "HOME": str(tmp_path),
        "FIXTURE": str(tmp_path),
    }


def old_keg(root, linked=True):
    """A working previous installation: the active keg, with its commands linked."""
    old = root / "Cellar/sudo-secretspec/1.0"
    old.mkdir(parents=True)
    (old / "INSTALL_RECEIPT.json").write_text(json.dumps({"source": {"tap": TAP}}))
    links = [root / "opt/sudo-secretspec"]
    if linked:
        links.append(root / "var/homebrew/linked/sudo-secretspec")
    for link in links:
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(old)
    return old


def commands_run(root):
    return [json.loads(line)[0] for line in (root / "calls").read_text().splitlines()]


def assert_active(root, keg, linked=True):
    assert (root / "opt/sudo-secretspec").samefile(keg)
    record = root / "var/homebrew/linked/sudo-secretspec"
    assert record.samefile(keg) if linked else not record.exists()


def run(env, *args):
    return subprocess.run(
        [str(SCRIPT), *args],
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_fresh_install_trusts_formula_before_reading_it(installation):
    root, env = installation
    result = run(env)
    assert result.returncode == 0, result.stderr
    calls = [json.loads(line)[0] for line in (root / "calls").read_text().splitlines()]
    assert calls.index("trust") < calls.index("info") < calls.index("install")
    assert "cleanup" not in calls


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_successful_install_and_upgrade(installation):
    root, env = installation
    old = old_keg(root)
    outside = root / "Cellar/secretspec/1.0"
    outside.mkdir(parents=True)
    assert run(env, "2.0").returncode == 0
    assert run(env).returncode == 0
    assert not old.exists() and outside.exists()
    calls = [json.loads(line)[0] for line in (root / "calls").read_text().splitlines()]
    assert calls.count("upgrade") == calls.count("cleanup") == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
@pytest.mark.parametrize("linked", [True, False])
@pytest.mark.parametrize(
    "setting",
    [
        {"FAILED_POUR": "1"},
        {"BROKEN": "sudo-secretspec"},
        {"BROKEN": "secretspec"},
        {"LINK_FAILS": "1"},
    ],
)
def test_failed_replacement_leaves_old_keg_active_and_retries(
    installation, setting, linked
):
    root, env = installation
    old = old_keg(root, linked)
    if not linked:
        other = root / "bin/secretspec"
        other.parent.mkdir()
        other.touch(mode=0o755)
    out = run({**env, **setting})
    assert out.returncode != 0 and old.is_dir(), out.stderr
    assert_active(root, old, linked)
    assert not (old.parent / "2.0").exists()
    assert "cleanup" not in commands_run(root)
    retry = run(env)
    assert retry.returncode == 0, retry.stderr
    assert [keg.name for keg in old.parent.iterdir()] == ["2.0"]
    assert (root / "opt/sudo-secretspec").samefile(old.parent / "2.0")


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_active_broken_target_is_replaced(installation):
    root, env = installation
    old = old_keg(root)
    assert run({**env, "RETAINED": "1"}).returncode != 0
    broken = old.parent / "2.0/bin/secretspec"
    broken.write_text("#!/bin/sh\necho secretspec broken\n")
    out = run({**env, "FAILED_POUR": "1"})
    assert out.returncode != 0, out.stdout
    assert_active(root, old)
    assert not broken.exists()
    assert list((root / "var/sudo-secretspec-rejected").iterdir())


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_failed_fresh_install_leaves_nothing_active(installation):
    root, env = installation
    assert run({**env, "BROKEN": "secretspec"}).returncode != 0
    assert not (root / "Cellar/sudo-secretspec/2.0").exists()
    assert not (root / "opt/sudo-secretspec").is_symlink()
    assert run(env).returncode == 0


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_retained_old_keg_is_not_success(installation):
    root, env = installation
    old = old_keg(root)
    assert run({**env, "RETAINED": "1"}).returncode != 0
    assert old.is_dir()


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_stale_tap_is_refreshed_first(installation):
    root, env = installation
    old_keg(root)
    result = run({**env, "STALE": "1"})
    assert result.returncode == 0, result.stderr
    assert "sudo-secretspec 2.0" in result.stdout


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
@pytest.mark.parametrize(
    "setting",
    [
        {"ORIGIN": "https://example.invalid/homebrew-sudo-secretspec"},
        {"BRANCH": "work"},
        {"DIRTY": "1"},
        {"AHEAD": "1"},
        {"OFFLINE": "1"},
    ],
)
def test_unusable_tap_changes_nothing(installation, setting):
    root, env = installation
    old = old_keg(root)
    assert run({**env, **setting}).returncode != 0
    assert_active(root, old)
    calls = commands_run(root)
    assert not {"trust", "info", "install", "upgrade"} & set(calls)


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_required_version_mismatch(installation):
    root, env = installation
    assert run(env, "1.0").returncode != 0
    assert not (root / "Cellar").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
def test_fresh_install_preserves_linked_upstream(installation):
    root, env = installation
    upstream = root / "opt/secretspec/bin/secretspec"
    upstream.parent.mkdir(parents=True)
    upstream.touch(mode=0o755)
    (root / "bin").mkdir()
    linked = root / "bin/secretspec"
    linked.symlink_to(upstream)
    result = run(env)
    assert result.returncode == 0, result.stderr
    calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
    assert ["install", "--force-bottle", "--skip-link", FORMULA] in calls
    assert linked.samefile(upstream)


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
@pytest.mark.parametrize("previous", [False, True])
def test_source_build_only_when_asked(installation, previous):
    root, env = installation
    if previous:
        old_keg(root)
    result = run(env, "--build-from-source", "2.0")
    assert result.returncode == 0, result.stderr
    calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
    action = "upgrade" if previous else "install"
    assert [action, "--build-from-source", FORMULA] in calls
    assert not any("--force-bottle" in call for call in calls)


@pytest.mark.skipif(os.geteuid() == 0, reason="Homebrew intentionally refuses root")
@pytest.mark.parametrize("args", [("2.0", "--build-from-source"), ("--head",)])
def test_other_arguments_are_refused(installation, args):
    root, env = installation
    assert run(env, *args).returncode != 0
    assert not (root / "calls").exists()
