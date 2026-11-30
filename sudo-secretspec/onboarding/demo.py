#!/usr/bin/env python3
"""Disposable SOPS/age onboarding demo for the collection helper (0.21.1-sudo.12+).

    python3 -I demo.py [--skill-dir /path/to/skills/secretspec]

Everything is synthetic and lives in a new temporary directory with its own HOME and age
identity, removed at the end. It uses a stand-in clipboard, never the real one, and needs no
account, credential or broker. It prints pass or fail only. Needs `secretspec` (with the sops
provider), `sops` and `age-keygen`; macOS or Linux.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import pty
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

TIMEOUT = 180
BATCH = ("DEMO_CLIENT_ID", "DEMO_API_KEY")
CLIPBOARD = "DEMO_WEBHOOK_TOKEN"
DERIVED = "DEMO_DERIVED"  # composed from another name, so a write to it must fail
failures: list[str] = []


def report(ok: bool, what: str) -> bool:
    print(f"{'PASS' if ok else 'FAIL'}  {what}", flush=True)
    if not ok:
        failures.append(what)
    return ok


def on_terminal(argv: list[str], env: dict[str, str], answers: list[tuple[str, str]]):
    """Run argv on its own controlling terminal and type each answer after its prompt."""
    master, slave = pty.openpty()
    proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env,
                            start_new_session=True,
                            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    os.close(slave)
    seen, pending, mark = b"", list(answers), 0
    deadline = time.monotonic() + TIMEOUT
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                seen += chunk
                if pending and pending[0][0].encode() in seen[mark:]:
                    mark = len(seen)
                    os.write(master, (pending.pop(0)[1] + "\n").encode())
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=max(1.0, deadline - time.monotonic()))
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(master)
    return rc, seen.decode("utf-8", "replace")


def demo(root: Path, collector: Path) -> None:
    home, work, shim, out = (root / n for n in ("home", "share", "shim", "receipts"))
    for directory in (home, work, shim, out):
        directory.mkdir(mode=0o700)
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home),
           "XDG_CONFIG_HOME": str(home / ".config"), "XDG_STATE_HOME": str(home / ".state"),
           "XDG_DATA_HOME": str(home / ".data"), "XDG_CACHE_HOME": str(home / ".cache"),
           "TMPDIR": str(root), "SECRETS_COLLECT_LOCK_DIR": str(root / "lock")}

    identity = root / "identity.txt"
    subprocess.run(["age-keygen", "-o", str(identity)], check=True, capture_output=True,
                   env=env, timeout=TIMEOUT)
    recipient = subprocess.run(["age-keygen", "-y", str(identity)], check=True,
                               capture_output=True, text=True, env=env,
                               timeout=TIMEOUT).stdout.strip()
    env["SOPS_AGE_KEY_FILE"] = str(identity)
    declarations = "".join(f'{n} = {{ description = "synthetic", required = false }}\n'
                           for n in (*BATCH, CLIPBOARD))
    declarations += (f'{DERIVED} = {{ description = "synthetic derived", '
                     f'composed = "id-${{{BATCH[0]}}}", required = false }}\n')
    manifest = work / "secretspec.toml"
    manifest.write_text(
        '[project]\nname = "onboarding-demo"\nrevision = "1.0"\n\n'
        '[providers]\nteam = "sops://secrets/{project}/{profile}.enc.yaml"\n\n'
        f"[profiles.demo]\n{declarations}\n[profiles.other]\n{declarations}")
    (work / ".sops.yaml").write_text(
        f"creation_rules:\n  - path_regex: secrets/.*\\.enc\\.yaml$\n    age: {recipient}\n")

    # Synthetic values. They exist only in this process, the encrypted file and, briefly, the
    # stand-in clipboard.
    values = {n: f"synthetic-{secrets.token_hex(12)}" for n in (*BATCH, CLIPBOARD)}
    transcript: list[str] = []

    base = [sys.executable, "-I", str(collector), "--destination", "sops",
            "--manifest", str(manifest), "--profile", "demo", "--provider", "team",
            "--reason", "disposable onboarding demo"]

    def receipt(name: str):
        path = out / f"{name}.json"
        return path, lambda: json.loads(path.read_text())

    def statuses(data: dict) -> dict[str, str]:
        return {s["name"]: s["status"] for s in data["secrets"]}

    def spec(name: str, length: bool = False) -> list[str]:
        return ["--secret", f"{name}=synthetic {name}" + (f":{len(values[name])}" if length else "")]

    def run(args: list[str], run_env: dict[str, str]):
        r = subprocess.run(args, env=run_env, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=TIMEOUT, start_new_session=True)
        transcript.append(r.stdout + r.stderr)
        return r

    path, load = receipt("preflight")
    r = run([*base, *spec(BATCH[0]), *spec(BATCH[1]), "--preflight", "--receipt", str(path)], env)
    if not report(r.returncode == 0 and load()["outcome"] == "preflight_ok",
                  "preflight of the destination and names, with nothing read"):
        # Safe to show: this fixture holds no value yet.
        print((r.stdout + r.stderr).strip() or "no output")
        why = run(["secretspec", "check", "--json", "--file", str(manifest), "--profile", "demo",
                   "--provider", "team", "--reason", "diagnose the demo"], env)
        print(why.stderr.strip()[:2000])
        return

    path, load = receipt("typed")
    rc, seen = on_terminal(
        [*base, *spec(BATCH[0]), *spec(BATCH[1]), "--receipt", str(path)], env,
        [*((f"synthetic {n}: ", values[n]) for n in BATCH), ("Store these? [y/N] ", "y")])
    transcript.append(seen)
    report(rc == 0 and statuses(load()) == dict.fromkeys(BATCH, "stored"),
           "typed batch of two values at hidden prompts, receipt says both stored")

    # A stand-in clipboard: the real one is never read or written.
    board = root / "stand-in-clipboard"
    clip_env = dict(env, PATH=f"{shim}{os.pathsep}{env['PATH']}")
    if sys.platform == "darwin":
        stand_ins = {"pbpaste": f'cat "{board}"', "pbcopy": f'cat > "{board}"'}
    else:  # stands in for wl-clipboard, where the helper also lists the types on offer
        clip_env["WAYLAND_DISPLAY"] = "stand-in"
        kinds = root / "stand-in-types"
        kinds.write_text("text/plain\n")
        stand_ins = {
            "wl-paste": f'if [ "$1" = --list-types ]; then cat "{kinds}"; else cat "{board}"; fi',
            "wl-copy": f'printf "%s\\n" "$2" > "{kinds}"\ncat > "{board}"'}
    for tool, body in stand_ins.items():
        (shim / tool).write_text(f"#!/bin/sh\n{body}\n")
        (shim / tool).chmod(0o700)
    board.write_text(values[CLIPBOARD])
    path, load = receipt("clipboard")
    r = run([*base, *spec(CLIPBOARD, True), "--clipboard", "--yes", "--receipt", str(path)],
            clip_env)
    report(r.returncode == 0 and statuses(load()) == {CLIPBOARD: "stored"}
           and load()["clipboard"] == "cleared" and values[CLIPBOARD] not in board.read_text(),
           "fresh-copy handshake on a stand-in clipboard, then cleared")

    path, load = receipt("stale")
    r = run([*base, *spec(CLIPBOARD, True), "--clipboard", "--yes", "--receipt", str(path)],
            clip_env)
    report(r.returncode == 1 and load()["outcome"] == "nothing_stored",
           "a second run without a fresh copy stores nothing")

    path, load = receipt("partial")
    values_partial = {BATCH[1]: values[BATCH[1]], DERIVED: f"synthetic-{secrets.token_hex(12)}"}
    rc, seen = on_terminal(
        [*base, *spec(BATCH[1]), "--secret", f"{DERIVED}=synthetic {DERIVED}",
         "--receipt", str(path)], env,
        [*((f"synthetic {n}: ", v) for n, v in values_partial.items()),
         ("Store these? [y/N] ", "y")])
    transcript.append(seen)
    report(rc == 1 and load()["outcome"] == "partial"
           and statuses(load()) == {BATCH[1]: "stored", DERIVED: "not_stored"},
           "partial failure is reported name by name")

    # Right value in the right profile: a child compares and prints one word.
    expected = root / "expected.json"
    expected.write_text(json.dumps(values))
    expected.chmod(0o600)
    compare = ("import json,os,sys; e=json.load(open(sys.argv[1])); "
               "print(' '.join(n+('=pass' if os.environ.get(n)==v else '=fail') "
               "for n,v in e.items()))")
    r = run(["secretspec", "run", "--file", str(manifest), "--profile", "demo",
             "--provider", "team", "--reason", "verify the demo", "--",
             sys.executable, "-I", "-c", compare, str(expected)], env)
    words = r.stdout.split()
    for name in values:
        report(f"{name}=pass" in words, f"profile demo received the right {name}")
    r = run(["secretspec", "check", "--json", "--file", str(manifest), "--profile", "other",
             "--provider", "team", "--reason", "verify the demo"], env)
    try:
        other = {s["name"]: s["status"] for s in json.loads(r.stdout)["secrets"]}
    except (ValueError, KeyError):
        other = {}
    report(bool(other) and all(other.get(n) == "missing_optional" for n in values),
           "the other profile received nothing")
    expected.unlink()

    every = [*values.values(), *values_partial.values()]
    report(not any(v in text for v in every for text in transcript),
           "no value in any helper, engine or terminal output")
    blobs = [p.read_bytes() for p in root.rglob("*") if p.is_file()]
    report(not any(v.encode() in blob for v in every for blob in blobs),
           "no plaintext value in any file left behind (receipts, logs, encrypted store)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Disposable onboarding demo with synthetic values.")
    ap.add_argument("--skill-dir", help="the installed `secretspec` skill directory to test "
                    "(default: the one in this checkout)")
    a = ap.parse_args()
    skill = (Path(a.skill_dir).expanduser() if a.skill_dir
             else Path(__file__).resolve().parents[2] / "skills/secretspec")
    collector = skill.resolve() / "scripts/secrets-collect.py"
    if not (skill / "SKILL.md").is_file() or not collector.is_file():
        print(f"FAIL  no complete secretspec skill at {skill}")
        return 1
    if "--destination" not in collector.read_text(encoding="utf-8"):
        print("FAIL  this skill's helper predates 0.21.1-sudo.12 and has no --destination")
        return 1
    missing = [t for t in ("secretspec", "sops", "age-keygen") if not shutil.which(t)]
    if missing:
        print(f"FAIL  not on PATH: {', '.join(missing)}")
        return 1
    root = Path(tempfile.mkdtemp(prefix="secretspec-demo-")).resolve()
    try:
        demo(root, collector)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        report(False, f"the demo stopped early ({type(e).__name__})")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    report(not root.exists(), "disposable fixture removed")
    print(f"DEMO FAILED ({len(failures)})" if failures else "DEMO PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
