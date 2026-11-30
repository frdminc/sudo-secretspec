"""Exercise the public tap command without touching the host package manager."""

import json
import os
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
if args[0] in ('tap','trust'):
    pass
elif args[0] == 'info':
    print(json.dumps({'formulae':[{'full_name':'frdminc/sudo-secretspec/sudo-secretspec',
                                  'versions':{'stable':'2.0'},'revision':0,'pinned':False}]}))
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
    (root/'opt').mkdir(exist_ok=True)
    (root/'opt/sudo-secretspec').symlink_to(target)
elif args[0] == 'cleanup':
    assert args==['cleanup','frdminc/sudo-secretspec/sudo-secretspec']
    if not env.get('RETAINED'):
        import shutil
        for keg in rack.iterdir():
            if keg!=target: shutil.rmtree(keg)
else:
    sys.exit(2)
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
    for name, source in [("brew", FAKE_BREW), ("plutil", PLIST)]:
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
    return tmp_path, {
        "PATH": str(commands),
        "HOME": str(tmp_path),
        "FIXTURE": str(tmp_path),
    }


def old_keg(root):
    old = root / "Cellar/sudo-secretspec/1.0"
    old.mkdir(parents=True)
    (old / "INSTALL_RECEIPT.json").write_text(json.dumps({"source": {"tap": TAP}}))
    return old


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
@pytest.mark.parametrize(
    "setting",
    [
        {"FAILED_POUR": "1"},
        {"BROKEN": "sudo-secretspec"},
        {"BROKEN": "secretspec"},
        {"RETAINED": "1"},
    ],
)
def test_failure_retains_old_keg(installation, setting):
    root, env = installation
    old = old_keg(root)
    out = run({**env, **setting})
    assert out.returncode != 0 and old.is_dir()
    if "RETAINED" not in setting:
        assert '["cleanup"' not in (root / "calls").read_text()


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
