"""secrets-collect.py destinations, preflight and receipts, with stub clients and a stub clipboard.

Synthetic values only; no real vault, provider or clipboard. Typed input runs on a real
pseudo-terminal that is the child's controlling terminal, so the transcript is what a person
would see. Every subprocess has a hard timeout.
"""
import contextlib
import fcntl
import importlib.util
import json
import os
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import termios
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "skills/secretspec/scripts/secrets-collect.py"
VALUE = "synthetic-Q7x9_primary"
VALUES = {"A": "synthetic-alpha-71c4", "B": "synthetic-bravo-92fd", "C": "synthetic-charlie-5a0e"}
LEN = len(VALUE)
TIMEOUT = 20

# One stub plays both clients. It logs argv, standard input and engine variables as JSON lines.
STUB = r'''
import json, os, signal, sys, time
client = os.path.basename(sys.argv[0])
argv = sys.argv[1:]
verb = argv[0]
cfg = os.environ.get
data = sys.stdin.buffer.read().decode() if verb == "set" else ""
with open(cfg("STUB_LOG"), "a") as log:
    log.write(json.dumps({"client": client, "argv": argv, "stdin": data,
                          "engine_env": sorted(k for k in os.environ
                                               if k.startswith("SECRETSPEC_"))}) + "\n")
declared = cfg("STUB_DECLARED", "A,B,C").split(",")
def flag(name):
    return argv[argv.index(name) + 1]
if verb == "schema":
    if cfg("STUB_QUERY_FAIL"):
        sys.exit("broker: refused")
    print(json.dumps({"properties": {n: {} for n in declared}}))
elif verb == "check":
    if cfg("STUB_QUERY_FAIL"):
        sys.exit("parse error near line: STORED_ELSEWHERE=synthetic-stored-elsewhere")
    uri = cfg("STUB_URI", "sops://secrets/{profile}.enc.yaml")
    if cfg("STUB_URI_SECOND"):
        if os.path.exists(cfg("STUB_LOG") + ".seen"):
            uri = cfg("STUB_URI_SECOND")
        open(cfg("STUB_LOG") + ".seen", "w").close()
    print(json.dumps({"profile": cfg("STUB_PROFILE") or flag("--profile"),
                      "provider": uri,
                      "secrets": [{"name": n, "status": "missing_required"} for n in declared]}))
    sys.exit(1)
elif verb == "set":
    name = argv[1]
    if client == "secretspec":
        print("Writing secret ...\n  target: /fixture/dev.enc.yaml [\"%s\"]" % name,
              file=sys.stderr)
    if name == cfg("FAIL_NAME"):
        print("provider rejected input " + data, file=sys.stderr)
        sys.exit(int(cfg("FAIL_RC", "1")))
    if name == cfg("WARN_NAME"):
        print("warning: synthetic cache note " + data, file=sys.stderr)
    if name == cfg("KILL_SELF_NAME"):
        os.kill(os.getpid(), signal.SIGKILL)
    if name == cfg("INT_NAME"):
        os.kill(os.getppid(), signal.SIGINT); time.sleep(5)
    if name == cfg("KILL_PARENT_NAME"):
        os.kill(os.getppid(), signal.SIGKILL); sys.exit(0)
    if name == cfg("LOCK_DIR_NAME"):
        os.chmod(cfg("STUB_RECEIPT_DIR"), 0o500)
elif verb == "add":
    pass
'''


# Runs the real script, but never lets it read this computer's broker settings. It also picks the
# platform (macOS unless a test says otherwise), so the stub clipboards work on any host; only this
# wrapper reads TEST_PLATFORM.
HERMETIC = """
import importlib.util, os, sys
sys.argv = sys.argv[1:]
spec = importlib.util.spec_from_file_location("collector", sys.argv[0])
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)
collector.BROKER_CONFIGS = ()
collector.PLATFORM = os.environ.get("TEST_PLATFORM", "darwin")
collector.CLIPBOARD_TIMEOUT = float(os.environ.get("TEST_CLIPBOARD_TIMEOUT",
                                                   collector.CLIPBOARD_TIMEOUT))
sys.exit(collector.main())
"""
COLLECTOR = [sys.executable, "-I", "-c", HERMETIC, str(SCRIPT)]


def synthetic_recipient(fill, prefix="age", length=52):
    """A well-formed (Bech32 checksummed) recipient that belongs to no one."""
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data = [alphabet.index(fill)] * length
    check = 1
    for value in ([ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
                  + data + [0] * 6):
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for bit, generator in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA,
                                         0x3D4233DD, 0x2A1462B3)):
            check ^= generator if top >> bit & 1 else 0
    check ^= 1
    data += [check >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(alphabet[value] for value in data)


class Fixture:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        for name in ("secretspec", "sudo-secretspec"):
            self.script(name, f"#!{sys.executable}\n{STUB}")
        self.clip = tmp_path / "clip"
        self.clip.write_text(VALUE)
        self.script("pbpaste", f"#!/bin/sh\ncat {self.clip}\n")
        self.script("pbcopy", f"#!/bin/sh\ncat > {self.clip}\n")
        self.log = tmp_path / "calls.jsonl"
        self.manifest = tmp_path / "secretspec.toml"
        self.manifest.write_text("# stubbed\n")
        (tmp_path / ".sops.yaml").write_text(
            f"creation_rules:\n  - age: {synthetic_recipient('p')}\n")
        self.private = tmp_path / "private"
        self.private.mkdir(mode=0o700)
        self.receipt = self.private / "receipt.json"
        self.env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "STUB_LOG": str(self.log),
            "STUB_RECEIPT_DIR": str(self.private),
            "SECRETS_COLLECT_LOCK_DIR": str(tmp_path / "lock"),
        }

    def script(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return str(path)

    def calls(self, verb=None):
        if not self.log.exists():
            return []
        found = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [c for c in found if verb is None or c["argv"][0] == verb]

    def sops(self, *more, kind="sops"):
        return ["--destination", kind, "--manifest", str(self.manifest), "--profile", "dev",
                "--provider", "team", "--receipt", str(self.receipt), *more]

    def read_receipt(self):
        return json.loads(self.receipt.read_text())

    def statuses(self):
        return {s["name"]: s["status"] for s in self.read_receipt()["secrets"]}

    def run(self, args, **extra):
        return subprocess.run(
            [*COLLECTOR, *args], env=dict(self.env, **extra),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=TIMEOUT,
            start_new_session=True,
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))

    def type(self, args, answers, **extra):
        """Run on a controlling terminal. `answers` is [(prompt to wait for, bytes to type)].
        Returns (exit status, everything the terminal showed)."""
        master, slave = pty.openpty()

        def controlling_terminal():
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            [*COLLECTOR, *args], env=dict(self.env, **extra),
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            preexec_fn=controlling_terminal)
        os.close(slave)
        seen, pending, mark = b"", list(answers), 0
        deadline = time.monotonic() + TIMEOUT
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.05)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    seen += chunk
                    # getpass flushes typed-ahead input, so type only after the prompt shows.
                    if pending and pending[0][0].encode() in seen[mark:]:
                        mark = len(seen)
                        answer = pending.pop(0)[1]
                        os.write(master, answer() if callable(answer) else answer)
                elif proc.poll() is not None:
                    break
            rc = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        finally:
            if proc.poll() is None:
                proc.kill()
            os.close(master)
        return rc, seen.decode("utf-8", "replace")


@pytest.fixture
def fx(tmp_path):
    return Fixture(tmp_path)


def clip_args(name="A", length=LEN):
    return ["--secret", f"{name}=synthetic {name}:{length}", "--clipboard", "--yes"]


def typed_args(*names):
    return [part for n in names for part in ("--secret", f"{n}=value for {n}")]


def typed_answers(*names, confirm=b"y\n"):
    answers = [(f"value for {n}: ", VALUES[n].encode() + b"\n") for n in names]
    return answers + ([("Store these? [y/N] ", confirm)] if confirm else [])


def assert_no_value(text, *values):
    for value in values or (VALUE, *VALUES.values()):
        assert value not in text


# --- the destination is explicit, checked first and never substituted -----------------------

@pytest.mark.parametrize("args, why", [
    (["--preflight"], "explicit --destination"),
    (["--receipt", "/x/r.json"], "explicit --destination"),
    (["--manifest", "/x/secretspec.toml"], "explicit --destination"),
    (["--profile", "dev"], "explicit --destination"),
    (["--destination", "managed", "--profile", "dev"], "takes no"),
    (["--destination", "sops", "--profile", "dev", "--provider", "team"], "needs --manifest"),
    (["--destination", "project", "--manifest", "relative.toml", "--profile", "d",
      "--provider", "p"], "absolute path"),
])
def test_incomplete_destinations_are_refused_before_anything_is_read(fx, args, why):
    r = fx.run([*clip_args(), *args])
    assert r.returncode == 2 and why in r.stderr, r.stderr
    assert fx.calls() == [] and fx.clip.read_text() == VALUE and not fx.receipt.exists()


@pytest.mark.parametrize("extra, why", [
    (["--declare"], "--declare is for the managed broker"),
    (["--provider", "sops://other.enc.yaml"], "not a URI"),
    (["--secret", f"A=again:{LEN}", "--preflight"], "each name may appear once"),
])
def test_unusable_project_options_are_refused(fx, extra, why):
    r = fx.run([*fx.sops(*clip_args()), *extra])
    assert r.returncode == 2 and why in r.stderr, r.stderr
    assert fx.calls() == [] and fx.clip.read_text() == VALUE and not fx.receipt.exists()


def test_explicit_destination_refuses_the_clipboard_mode_that_does_not_clear(fx):
    rc, seen = fx.type(fx.sops("--secret", f"A=a:{LEN}", "--clipboard"), [])
    assert rc == 2 and "needs --yes" in seen
    assert fx.calls() == [] and fx.clip.read_text() == VALUE


def test_explicit_destination_refuses_typed_input_without_a_terminal(fx):
    r = fx.run(fx.sops(*typed_args("A")))
    assert r.returncode == 2 and "own terminal" in r.stderr
    assert fx.calls() == [] and not fx.receipt.exists()


@pytest.mark.parametrize("kind", ["project", "sops"])
def test_preflight_reads_nothing_and_stores_nothing(fx, kind):
    r = fx.run(fx.sops(*clip_args(), *clip_args("B")[:2], "--preflight", kind=kind))
    assert r.returncode == 0, r.stderr
    assert fx.clip.read_text() == VALUE
    assert [c["argv"][0] for c in fx.calls()] == ["check"]
    receipt = fx.read_receipt()
    assert receipt["outcome"] == "preflight_ok" and receipt["phase"] == "preflight"
    assert receipt["destination"] == {"kind": kind, "manifest": str(fx.manifest),
                                      "profile": "dev", "provider": "team"}
    assert fx.statuses() == {"A": "pending", "B": "pending"}
    assert receipt["clipboard"] == "unchanged" and receipt["exit_code"] == 0
    assert stat.S_IMODE(fx.receipt.stat().st_mode) == 0o600
    assert list(fx.private.iterdir()) == [fx.receipt]  # no temporary file left


def test_preflight_still_requires_the_clipboard_length(fx):
    r = fx.run(fx.sops("--secret", "A=a", "--clipboard", "--preflight"))
    assert r.returncode == 2 and "expected length" in r.stderr
    assert fx.calls() == [] and not fx.receipt.exists()


@pytest.mark.parametrize("extra, reason", [
    ({"STUB_DECLARED": "B"}, "not_declared"),
    ({"STUB_PROFILE": "prod"}, "wrong_destination"),
    ({"STUB_URI": "dotenv://.env"}, "wrong_destination"),
    ({"STUB_QUERY_FAIL": "1"}, "destination_check_failed"),
])
def test_failed_preflight_reads_no_value_and_never_falls_back(fx, extra, reason):
    r = fx.run(fx.sops(*clip_args()), **extra)
    assert r.returncode == 1 and "PREFLIGHT FAILED" in r.stderr, r.stderr
    assert fx.clip.read_text() == VALUE
    assert [(c["client"], c["argv"][0]) for c in fx.calls()] == [("secretspec", "check")]
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["reason"]) == ("preflight_failed", reason)
    assert fx.statuses() == {"A": "not_declared" if reason == "not_declared" else "not_stored"}
    assert "synthetic-stored-elsewhere" not in r.stdout + r.stderr


def test_missing_client_fails_preflight_and_does_not_use_the_broker(fx):
    (fx.bin / "secretspec").unlink()
    r = fx.run(fx.sops(*clip_args()))
    assert r.returncode == 1 and "secretspec is not on PATH" in r.stderr
    assert fx.calls() == [] and fx.read_receipt()["reason"] == "client_missing"


# --- accepted paths --------------------------------------------------------------------------

def test_clipboard_to_sops_pins_the_target_and_reports_names_only(fx):
    r = fx.run(fx.sops(*clip_args()), SECRETSPEC_PROFILE="prod", SECRETSPEC_PROVIDER="keyring",
               SECRETSPEC_FILE="/elsewhere", SECRETSPEC_SCOPE="s")
    assert r.returncode == 0, r.stderr
    check, recheck, stored = fx.calls()
    assert recheck["argv"] == check["argv"]
    pinned = ["--file", str(fx.manifest), "--profile", "dev", "--provider", "team",
              "--reason", "store values supplied by the operator"]
    assert check["argv"] == ["check", "--json", *pinned] and check["stdin"] == ""
    assert stored["argv"] == ["set", "A", *pinned] and stored["stdin"] == VALUE
    assert check["engine_env"] == stored["engine_env"] == []
    assert {c["client"] for c in fx.calls()} == {"secretspec"}
    assert 'target: /fixture/dev.enc.yaml ["A"]' in r.stdout
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["phase"], receipt["clipboard"], receipt["exit_code"]) == (
        "stored", "collect", "cleared", 0)
    assert fx.statuses() == {"A": "stored"}
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())
    assert str(LEN) not in fx.receipt.read_text().replace(str(fx.tmp), "")
    assert VALUE != fx.clip.read_text()


def test_typed_batch_stores_each_name_and_shows_no_value(fx):
    rc, seen = fx.type(fx.sops(*typed_args("A", "B", "C")), typed_answers("A", "B", "C"))
    assert rc == 0, seen
    assert [(c["argv"][1], c["stdin"]) for c in fx.calls("set")] == list(VALUES.items())
    assert fx.statuses() == dict.fromkeys("ABC", "stored")
    assert fx.read_receipt()["clipboard"] == "not_used"
    assert_no_value(seen + fx.receipt.read_text())


def test_managed_preflight_uses_declared_names_then_stores(fx):
    args = ["--destination", "managed", "--receipt", str(fx.receipt), *clip_args()]
    r = fx.run(args)
    assert r.returncode == 0, r.stderr
    assert [(c["client"], c["argv"][0]) for c in fx.calls()] == [
        ("sudo-secretspec", "schema"), ("sudo-secretspec", "set")]
    assert fx.read_receipt()["destination"] == {"kind": "managed"}
    assert fx.statuses() == {"A": "stored"}


def test_managed_preflight_rejects_an_undeclared_name_unless_declaring(fx):
    args = ["--destination", "managed", "--receipt", str(fx.receipt), *clip_args()]
    r = fx.run(args, STUB_DECLARED="B")
    assert r.returncode == 1 and "not declared" in r.stderr
    assert fx.clip.read_text() == VALUE and fx.calls("set") == []
    fx.receipt.unlink()
    r = fx.run([*args, "--declare"], STUB_DECLARED="B")
    assert r.returncode == 0, r.stderr
    assert [c["argv"][0] for c in fx.calls()][-3:] == ["schema", "add", "set"]


# --- partial failure, unknown outcomes and cancellation --------------------------------------

def test_partial_failure_reports_each_name_and_withholds_echoed_values(fx):
    got = fx.tmp / "notice"
    notifier = fx.script("notifier", f'#!/bin/sh\necho "ROLE $1" > {got}\ncat >> {got}\n')
    rc, seen = fx.type(fx.sops(*typed_args("A", "B", "C"), "--notify-to", "requester"),
                       typed_answers("A", "B", "C"), FAIL_NAME="B",
                       SECRETS_COLLECT_NOTIFIER=notifier)
    assert rc == 1, seen
    assert "stored=[A] not_stored=[B, C]" in seen and "error text is withheld" in seen
    assert "provider rejected input" not in seen
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["reason"], receipt["notification"]) == (
        "partial", "store_failed", "sent")
    assert fx.statuses() == {"A": "stored", "B": "not_stored", "C": "not_stored"}
    message = got.read_text()
    assert message.startswith("ROLE requester\n") and "INCOMPLETE" in message
    assert "  A stored\n  B not_stored\n  C not_stored\n" in message
    assert str(fx.manifest) not in message
    assert_no_value(seen + message + fx.receipt.read_text())


def test_managed_error_that_repeats_the_value_is_withheld(fx):
    r = fx.run(["--destination", "managed", *clip_args()], FAIL_NAME="A")
    assert r.returncode == 1 and "error text withheld" in r.stderr
    assert_no_value(r.stdout + r.stderr)


@pytest.mark.parametrize("args, extra", [
    ("sops", {"KILL_SELF_NAME": "B"}),
    ("managed", {"FAIL_NAME": "B", "FAIL_RC": "126"}),
])
def test_an_unrecorded_store_is_unknown_not_failed(fx, args, extra):
    base = (fx.sops() if args == "sops"
            else ["--destination", "managed", "--receipt", str(fx.receipt)])
    rc, seen = fx.type([*base, *typed_args("A", "B", "C")], typed_answers("A", "B", "C"), **extra)
    assert rc == 1 and "UNKNOWN whether B was stored" in seen, seen
    assert "stored=[A] not_stored=[C] unknown=[B]" in seen
    assert fx.statuses() == {"A": "stored", "B": "unknown", "C": "not_stored"}
    assert fx.read_receipt()["outcome"] == "unknown"
    assert_no_value(seen)


@pytest.mark.parametrize("keys", [b"\x03", b"\x04"], ids=["ctrl-c", "end-of-input"])
def test_cancel_at_a_hidden_prompt_stores_nothing(fx, keys):
    rc, seen = fx.type(fx.sops(*typed_args("A", "B")),
                       [("value for A: ", VALUES["A"].encode() + b"\n"), ("value for B: ", keys)])
    assert rc == (130 if keys == b"\x03" else 1), seen
    assert fx.calls("set") == []
    receipt = fx.read_receipt()
    assert receipt["outcome"] == "nothing_stored" and receipt["exit_code"] == rc
    assert receipt["reason"] == ("cancelled" if keys == b"\x03" else "input_failed")
    assert fx.statuses() == {"A": "not_stored", "B": "not_stored"}
    assert_no_value(seen)


def test_declining_the_confirmation_stores_nothing(fx):
    rc, _ = fx.type(fx.sops(*typed_args("A")), typed_answers("A", confirm=b"n\n"))
    assert rc == 1 and fx.calls("set") == []
    assert fx.read_receipt()["reason"] == "cancelled"


def test_interrupt_while_storing_marks_the_name_in_flight_unknown(fx):
    rc, seen = fx.type(fx.sops(*typed_args("A", "B", "C")), typed_answers("A", "B", "C"),
                       INT_NAME="B")
    assert rc == 130, seen
    assert fx.statuses() == {"A": "stored", "B": "unknown", "C": "not_stored"}
    assert (fx.read_receipt()["outcome"], fx.read_receipt()["reason"]) == ("unknown", "cancelled")


def test_a_hard_kill_leaves_an_honest_receipt(fx):
    rc, _ = fx.type(fx.sops(*typed_args("A", "B", "C")), typed_answers("A", "B", "C"),
                    KILL_PARENT_NAME="B")
    assert rc == -signal.SIGKILL
    receipt = fx.read_receipt()
    assert receipt["outcome"] == "in_progress" and receipt["exit_code"] is None
    assert fx.statuses() == {"A": "stored", "B": "unknown", "C": "pending"}


def test_rejected_clipboard_value_is_cleared_and_reported(fx):
    r = fx.run(fx.sops(*clip_args(length=LEN + 1)))
    assert r.returncode == 1 and fx.calls("set") == []
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["reason"], receipt["clipboard"]) == (
        "nothing_stored", "validation_failed", "cleared")
    assert VALUE not in fx.clip.read_text()
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())


def test_a_clipboard_that_cannot_be_cleared_is_in_the_receipt(fx):
    fx.script("pbcopy", "#!/bin/sh\nexit 1\n")
    r = fx.run(fx.sops(*clip_args()))
    assert r.returncode == 3, r.stderr
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["clipboard"], receipt["exit_code"]) == (
        "stored", "not_cleared", 3)


def test_dry_run_is_reported_as_such(fx):
    r = fx.run(fx.sops(*clip_args(), "--dry-run"))
    assert r.returncode == 0 and fx.calls("set") == []
    assert fx.read_receipt()["outcome"] == "dry_run_ok"
    assert fx.statuses() == {"A": "not_stored"}


# --- receipt delivery ------------------------------------------------------------------------

def test_a_receipt_is_never_overwritten(fx):
    fx.receipt.write_text("earlier")
    r = fx.run(fx.sops(*clip_args()))
    assert r.returncode == 2 and "already exists" in r.stderr
    assert fx.receipt.read_text() == "earlier"
    assert fx.calls() == [] and fx.clip.read_text() == VALUE


def test_a_dangling_receipt_symlink_is_not_followed(fx):
    elsewhere = fx.tmp / "elsewhere"
    fx.receipt.symlink_to(elsewhere)
    r = fx.run(fx.sops(*clip_args()))
    assert r.returncode == 2 and not elsewhere.exists() and fx.clip.read_text() == VALUE


@pytest.mark.parametrize("case", ["relative", "missing", "shared"])
def test_an_unsafe_receipt_location_is_refused(fx, case):
    if case == "shared":
        fx.private.chmod(0o777)
    path = {"relative": "r.json", "missing": str(fx.tmp / "none/r.json"),
            "shared": str(fx.receipt)}[case]
    args = fx.sops(*clip_args())
    args[args.index("--receipt") + 1] = path
    r = fx.run(args)
    assert r.returncode == 2, r.stderr
    assert fx.calls() == [] and fx.clip.read_text() == VALUE


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_a_receipt_that_cannot_be_finalised_exits_4(fx):
    try:
        r = fx.run(fx.sops(*clip_args()), LOCK_DIR_NAME="A")
    finally:
        fx.private.chmod(0o700)
    assert r.returncode == 4 and "could NOT be finalised" in r.stderr, r.stderr
    assert fx.statuses() == {"A": "unknown"}  # the last state written is still honest


def test_notification_failure_keeps_the_store_and_says_so(fx):
    notifier = fx.script("notifier", "#!/bin/sh\nexit 7\n")
    r = fx.run(fx.sops(*clip_args(), "--notify-to", "requester"),
               SECRETS_COLLECT_NOTIFIER=notifier)
    assert r.returncode == 0 and "could NOT notify requester (exit 7)" in r.stderr
    assert fx.read_receipt()["notification"] == "failed"
    assert fx.statuses() == {"A": "stored"}


def test_notification_is_marked_skipped_when_nothing_was_attempted(fx):
    notifier = fx.script("notifier", "#!/bin/sh\nexit 0\n")
    fx.run(fx.sops(*clip_args(length=1), "--notify-to", "requester"),
           SECRETS_COLLECT_NOTIFIER=notifier)
    assert fx.read_receipt()["notification"] == "skipped"


# --- the disposable demo, against the real engine --------------------------------------------

@pytest.mark.skipif(not all(shutil.which(t) for t in ("secretspec", "sops", "age-keygen")),
                    reason="needs secretspec, sops and age")
@pytest.mark.parametrize("installed", [False, True], ids=["checkout", "installed-copy"])
def test_disposable_demo_passes_with_real_tools(tmp_path, installed):
    args = [sys.executable, "-I", str(ROOT / "sudo-secretspec/onboarding/demo.py")]
    if installed:
        subprocess.run(["bash", str(ROOT / "packaging/install-skills.sh"),
                        str(tmp_path / "skills")], check=True, timeout=TIMEOUT)
        args += ["--skill-dir", str(tmp_path / "skills/secretspec")]
    r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=600)
    assert r.returncode == 0 and "DEMO PASSED" in r.stdout, r.stdout + r.stderr
    assert "FAIL" not in r.stdout


def test_demo_rejects_an_incomplete_skill_directory(tmp_path):
    r = subprocess.run([sys.executable, "-I", str(ROOT / "sudo-secretspec/onboarding/demo.py"),
                        "--skill-dir", str(tmp_path)], capture_output=True, text=True,
                       timeout=TIMEOUT)
    assert r.returncode == 1 and "no complete secretspec skill" in r.stdout


# --- the broker's storage is never a project or SOPS destination ------------------------------

@pytest.fixture(scope="module")
def module():
    spec = importlib.util.spec_from_file_location("secrets_collect_under_test", SCRIPT)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


@pytest.fixture
def broker(module, monkeypatch, tmp_path):
    """A synthetic broker layout that replaces the module's real path lists."""
    state, custom, work = (tmp_path / n for n in ("broker-state", "custom-vault", "work"))
    for directory in (state, custom, work):
        directory.mkdir()
    (state / "secretspec.toml").write_text("# synthetic\n")
    settings = tmp_path / "broker.toml"
    settings.write_text(f'engine = "/synthetic/engine"\nvault = "{custom}"\n')
    monkeypatch.setattr(module, "BROKER_ROOTS", (str(state),))
    monkeypatch.setattr(module, "BROKER_CONFIGS", (str(settings),))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(module.shutil, "which", lambda name: name)
    monkeypatch.setattr(module, "_query",
                        lambda *a: pytest.fail("the engine ran against broker storage"))
    return tmp_path


def refused_code(module, manifest, kind="project"):
    dest = module.Destination(kind, str(manifest), "dev", "team", True)
    with pytest.raises(module.PreflightError) as caught:
        module.preflight(dest, ["A"], "synthetic", False)
    return caught.value.code


def write_manifest(path, uri, project_extra=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'[project]\nname = "p"\n{project_extra}[providers]\nteam = "{uri}"\n')
    return path


@pytest.mark.parametrize("uri", [
    "dotenv://{root}/broker-state/.env",
    "sops://{root}/custom-vault/share.yaml",          # a custom vault named by the settings file
    "dotenv:../broker-state/.env",                    # relative to the manifest
    "dotenv://localhost{root}/broker-state/.env",
    "sops://safe.yaml?config={root}/broker.toml",     # a query value naming the settings file
    "dotenv://{root}/BROKER-STATE/.env",              # macOS volumes ignore case
    "dotenv://{root}/broker%2Dstate/.env",
    "sops://link/{{profile}}.yaml",                   # a template through a symlink
    "sops://{{project}}-link/x.yaml",
])
def test_a_provider_uri_naming_broker_storage_is_refused(module, broker, uri):
    work = broker / "work"
    (work / "link").symlink_to(broker / "broker-state")
    (work / "p-link").symlink_to(broker / "broker-state")
    manifest = write_manifest(work / "secretspec.toml", uri.format(root=broker))
    assert refused_code(module, manifest) == "broker_storage"


@pytest.mark.parametrize("case", [
    "manifest", "manifest-symlink", "directory-symlink", "store-symlink", "default-dotenv",
    "default-sops", "extends-directory", "extends-file", "extends-chain", "user-config"])
def test_indirect_routes_to_broker_storage_are_refused(module, broker, case):
    work, state = broker / "work", broker / "broker-state"
    manifest = write_manifest(work / "secretspec.toml", "dotenv://safe.env")
    if case == "manifest":
        manifest = state / "secretspec.toml"
    elif case == "manifest-symlink":
        manifest = work / "linked.toml"
        manifest.symlink_to(state / "secretspec.toml")
    elif case == "directory-symlink":
        (broker / "alias").symlink_to(state)
        manifest = broker / "alias/secretspec.toml"
    elif case == "store-symlink":
        (work / "safe.env").symlink_to(state / ".env")  # dangling is enough
    elif case == "default-dotenv":
        (work / ".env").symlink_to(state / ".env")
    elif case == "default-sops":
        (work / "secrets.enc.yaml").symlink_to(state / "share.yaml")
    elif case == "extends-directory":
        write_manifest(manifest, "dotenv://safe.env", 'extends = ["../broker-state"]\n')
    elif case == "extends-file":
        write_manifest(manifest, "dotenv://safe.env",
                       'extends = ["../broker-state/secretspec.toml"]\n')
    elif case == "extends-chain":
        write_manifest(manifest, "dotenv://safe.env", 'extends = ["../parent/base.toml"]\n')
        write_manifest(broker / "parent/base.toml", "dotenv:../broker-state/.env")
    elif case == "user-config":
        user = broker / "xdg/secretspec/config.toml"
        user.parent.mkdir(parents=True)
        user.write_text(f'[defaults.providers]\nteam = "dotenv://{state}/.env"\n')
    assert refused_code(module, manifest) == "broker_storage"


@pytest.mark.parametrize("kind", ["project", "sops"])
def test_a_provider_the_engine_resolves_into_broker_storage_is_refused(module, broker,
                                                                       monkeypatch, kind):
    manifest = write_manifest(broker / "work/secretspec.toml", "dotenv://safe.env")
    answer = json.dumps({"profile": "dev", "secrets": [{"name": "A"}],
                         "provider": f"sops://{broker}/broker-state/dev.yaml"})
    monkeypatch.setattr(module, "_query",
                        lambda argv, env: subprocess.CompletedProcess(argv, 0, answer, ""))
    assert refused_code(module, manifest, kind) == "broker_storage"


def test_ordinary_destinations_pass_the_broker_check(module, broker):
    work = broker / "work"
    write_manifest(broker / "parent/secretspec.toml", "keyring://")
    manifest = write_manifest(work / "secretspec.toml",
                              "sops://secrets/{project}/{profile}.enc.yaml",
                              'extends = ["../parent"]\n')
    (work / "broker-state-notes").mkdir()  # a similar name is not the broker's
    manifest.write_text(manifest.read_text() + 'other = "dotenv://broker-state-notes/.env"\n'
                        f'long = "{"x" * 600}"\nroot = "/"\nhome = "~"\n')
    module.inspect_configuration(module.Destination("sops", str(manifest), "dev", "team", True))


def test_a_refused_destination_is_reported_in_the_receipt(fx):
    fx.manifest.write_text('[providers]\nteam = "dotenv:///var/lib/sudo-secretspec/.env"\n')
    r = fx.run(fx.sops("--secret", "A=a", "--preflight"))
    assert r.returncode == 1
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["reason"]) == ("preflight_failed", "broker_storage")
    assert not fx.calls()


# --- static review findings ------------------------------------------------------------------

@pytest.mark.parametrize("providers", [
    'team = { uri = "sops://s.yaml", cache = { provider = "dotenv", max_age = "1h" } }',
    'team = { uri = "sops://s.yaml", "cache" = { provider = "dotenv", max_age = "1h" } }',
    'team.uri = "sops://s.yaml"\nteam.cache.provider = "dotenv"',
    '[providers.team]\nuri = "sops://s.yaml"\n[providers.team.cache]\nprovider = "dotenv"',
])
@pytest.mark.parametrize("where", ["manifest", "extended", "user"])
def test_a_cache_policy_anywhere_is_refused(module, broker, providers, where):
    work = broker / "work"
    work.mkdir(exist_ok=True)
    manifest = work / "secretspec.toml"
    manifest.write_text('[project]\nname = "p"\n')
    target = manifest
    if where == "extended":
        manifest.write_text('[project]\nname = "p"\nextends = ["../parent"]\n')
        target = broker / "parent/secretspec.toml"
    elif where == "user":
        target = broker / "xdg/secretspec/config.toml"
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a") as f:
        f.write(f"[providers]\n{providers}\n")
    assert refused_code(module, manifest, "sops") == "cached_provider"


def test_the_word_cache_in_comments_and_text_is_allowed(module):
    assert not module._declares_cache(module._parse_toml(
        "synthetic",
        '# cache = off\n[providers]\nteam = "sops://cache.yaml" # cache.\n'
        'A = { description = "Token for the build cache." }\nCACHE = { description = "x" }\n'
        'B = { description = """a\ncache = 1""" }\n'))


@pytest.mark.parametrize("code", ["125", "126"])
def test_broker_outcomes_without_a_known_state_are_unknown(fx, code):
    r = fx.run(["--destination", "managed", "--receipt", str(fx.receipt), *clip_args()],
               FAIL_NAME="A", FAIL_RC=code)
    assert r.returncode == 1 and fx.statuses() == {"A": "unknown"}


def test_no_write_follows_a_receipt_that_cannot_be_updated(fx):
    rc, seen = fx.type(
        fx.sops("--secret", "A=a", "--secret", "B=b"),
        [("a: ", VALUES["A"].encode() + b"\n"), ("b: ", VALUES["B"].encode() + b"\n"),
         ("Store these? [y/N] ", b"y\n")],
        LOCK_DIR_NAME="A")
    fx.private.chmod(0o700)
    assert [c["argv"][1] for c in fx.calls("set")] == ["A"]
    assert rc != 0 and "NOT storing B" in seen


def test_a_destination_that_changes_during_entry_stores_nothing(fx):
    r = fx.run(fx.sops(*clip_args()), STUB_URI_SECOND="sops://elsewhere.yaml")
    assert r.returncode == 1 and not fx.calls("set")
    assert fx.read_receipt()["reason"] == "destination_changed"


def test_the_store_and_its_recipients_are_shown_without_credentials(fx):
    recipient = synthetic_recipient("q")
    (fx.tmp / ".sops.yaml").write_text(f"creation_rules:\n  - age: {recipient}\n")
    r = fx.run(fx.sops("--secret", "A=a", "--preflight"),
               STUB_URI="sops://user:hidden@secrets/dev.yaml?token=hidden")
    assert r.returncode == 0, r.stderr
    assert "Store: sops://secrets/dev.yaml" in r.stdout and recipient in r.stdout
    assert "hidden@" not in r.stdout and "token=" not in r.stdout


def test_an_engine_warning_after_a_write_is_recorded_without_its_text(fx):
    r = fx.run(fx.sops(*clip_args()), WARN_NAME="A")
    assert r.returncode == 0 and fx.read_receipt()["store_warnings"] == ["A"]
    assert "synthetic cache note" not in r.stdout + r.stderr and VALUE not in r.stderr


@pytest.mark.parametrize("case", ["preflight", "refusal"])
def test_an_early_exit_says_the_clipboard_may_still_hold_the_value(fx, case):
    extra = {"STUB_QUERY_FAIL": "1"} if case == "preflight" else {}
    args = fx.sops(*clip_args())
    if case == "refusal":
        args = [a for a in args if a != "--yes"]
    r = fx.run(args, **extra)
    assert r.returncode in (1, 2) and "was NOT cleared" in r.stderr
    assert fx.clip.read_text() == VALUE
    if case == "preflight":
        assert fx.read_receipt()["clipboard"] == "not_cleared"


@pytest.mark.skipif(not shutil.which("secretspec"), reason="needs secretspec")
def test_a_cached_alias_the_real_engine_accepts_is_refused(fx):
    fx.manifest.write_text(
        '[project]\nname = "p"\nrevision = "1.0"\n[providers]\n'
        'copy = "dotenv://copy.txt"\n'
        'team = { uri = "dotenv://source.txt", cache = { provider = "copy", max_age = "1h" } }\n'
        '[profiles.dev]\nA = { description = "synthetic", required = false }\n')
    engine = subprocess.run(
        ["secretspec", "check", "--json", "--file", str(fx.manifest), "--profile", "dev",
         "--provider", "team", "--reason", "synthetic"], env={**fx.env, "PATH": os.environ["PATH"]},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=TIMEOUT)
    assert "source.txt" in json.loads(engine.stdout)["provider"]
    r = fx.run(fx.sops("--secret", "A=a", "--preflight", kind="project"),
               PATH=os.environ["PATH"])
    assert r.returncode == 1 and fx.read_receipt()["reason"] == "cached_provider"


# --- configuration that cannot be read or understood completely --------------------------------

ESCAPED_CACHE = '"c\\u0061che"'
PLACES = ["manifest", "extended", "user", "broker settings"]


def configured(broker, where):
    """A manifest that is accepted as written, and the file the case is about."""
    manifest = write_manifest(broker / "work/secretspec.toml", "sops://s.yaml")
    target = manifest
    if where == "extended":
        manifest.write_text('[project]\nname = "p"\nextends = ["../parent"]\n')
        target = write_manifest(broker / "parent/secretspec.toml", "sops://s.yaml")
    elif where == "user":
        target = broker / "xdg/secretspec/config.toml"
        target.parent.mkdir(parents=True)
        target.write_text("[defaults]\n")
    elif where == "broker settings":
        target = broker / "broker.toml"
    return manifest, target


def spoil(target, how):
    if how == "oversize":
        with target.open("a") as f:
            f.write("#" * 100 + "\n[providers.late]\nuri = 'sops://l.yaml'\n")
    elif how == "unreadable":
        if os.geteuid() == 0:
            pytest.skip("root reads every file")
        target.chmod(0)
    elif how == "not utf-8":
        target.write_bytes(target.read_bytes() + b"# \xff\n")
    elif how == "not toml":
        target.write_text(target.read_text() + "= broken\n")
    else:
        target.unlink()
        if how == "directory":
            target.mkdir()
        elif how == "pipe":
            os.mkfifo(target)
        elif how == "dangling link":
            target.symlink_to(target.parent / "nowhere")


@pytest.mark.parametrize("how", ["oversize", "unreadable", "not utf-8", "not toml", "directory",
                                 "pipe", "dangling link"])
@pytest.mark.parametrize("where", PLACES)
def test_configuration_that_cannot_be_read_completely_is_refused(module, broker, monkeypatch,
                                                                 where, how):
    manifest, target = configured(broker, where)
    if how == "oversize":
        monkeypatch.setattr(module, "SETTINGS_LIMIT", target.stat().st_size + 50)
    spoil(target, how)
    assert refused_code(module, manifest, "sops") == "unreadable_configuration"


@pytest.mark.parametrize("where", ["manifest", "extended"])
def test_a_named_manifest_that_is_absent_is_refused(module, broker, where):
    manifest, target = configured(broker, where)
    target.unlink()
    assert refused_code(module, manifest, "sops") == "unreadable_configuration"


def test_the_full_length_limit_refuses_rather_than_truncates(module, broker):
    manifest, _ = configured(broker, "manifest")
    with manifest.open("a") as f:
        f.write("#" * module.SETTINGS_LIMIT + "\n")
    assert refused_code(module, manifest, "sops") == "unreadable_configuration"


@pytest.mark.parametrize("providers", [
    f'team = {{ uri = "sops://s.yaml", {ESCAPED_CACHE} = {{ provider = "c", max_age = "1h" }} }}',
    # TOML 1.1, which the engine reads: a multi-line inline table with a trailing comma.
    'team = {\n  uri = "sops://s.yaml",\n  cache = { provider = "c", max_age = "1h" },\n}',
])
def test_cache_keys_are_read_as_toml_not_as_text(module, broker, providers):
    manifest = broker / "work/secretspec.toml"
    manifest.write_text(f'[project]\nname = "p"\n[providers]\n{providers}\n')
    assert refused_code(module, manifest, "sops") == "cached_provider"


def test_an_escaped_extends_key_is_followed(module, broker):
    manifest = broker / "work/secretspec.toml"
    manifest.write_text('[project]\nname = "p"\n"ext\\u0065nds" = ["../p\\u0061rent"]\n')
    write_manifest(broker / "parent/secretspec.toml", "sops://s.yaml")
    with (broker / "parent/secretspec.toml").open("a") as f:
        f.write('other = { uri = "sops://o.yaml", cache = { provider = "c" } }\n')
    assert refused_code(module, manifest, "sops") == "cached_provider"


def test_an_escaped_path_to_broker_storage_is_refused(module, broker):
    manifest = write_manifest(broker / "work/secretspec.toml",
                              "sops://../broker-st\\u0061te/x.yaml")
    assert refused_code(module, manifest, "sops") == "broker_storage"


@pytest.mark.parametrize("extends", ['"../parent"', "[1]"])
def test_an_extends_of_the_wrong_shape_is_refused(module, broker, extends):
    manifest = broker / "work/secretspec.toml"
    manifest.write_text(f'[project]\nname = "p"\nextends = {extends}\n')
    assert refused_code(module, manifest, "sops") == "ambiguous_configuration"


def test_the_bundled_parser_leaves_the_skill_unchanged(fx):
    r = fx.run(fx.sops("--secret", "A=a", "--preflight"))
    assert r.returncode == 0, r.stderr
    assert not list((SCRIPT.parent / "_vendor").rglob("__pycache__"))


# --- who a share is encrypted to ---------------------------------------------------------------

RULES = synthetic_recipient("r")
FILE = synthetic_recipient("f")
OTHER = synthetic_recipient("v")


def share(broker, uri="sops://secrets/{profile}.enc.yaml", rules=True):
    work = broker / "work"
    if rules:
        (work / ".sops.yaml").write_text(f"creation_rules:\n  - age: {RULES}\n")
    return uri, work


def routed(module, work, uri):
    dest = module.Destination("sops", str(work / "secretspec.toml"), "dev", "team", True)
    return module._route(dest, uri, "fp", "p")


def route_code(module, work, uri):
    with pytest.raises(module.PreflightError) as caught:
        routed(module, work, uri)
    return caught.value.code


@pytest.mark.parametrize("how", ["oversize", "unreadable", "not utf-8", "directory", "pipe",
                                 "dangling link"])
@pytest.mark.parametrize("which", ["rules", "encrypted file"])
def test_share_files_that_cannot_be_read_completely_are_refused(module, broker, monkeypatch,
                                                                which, how):
    uri, work = share(broker)
    # A readable parent rules file must never stand in for the unreadable nearer one.
    (broker / ".sops.yaml").write_text(f"creation_rules:\n  - age: {OTHER}\n")
    (work / "secrets").mkdir()
    (work / "secrets/dev.enc.yaml").write_text(f"sops:\n  age:\n    - recipient: {FILE}\n")
    target = work / (".sops.yaml" if which == "rules" else "secrets/dev.enc.yaml")
    if how == "oversize":
        monkeypatch.setattr(module, "SETTINGS_LIMIT", 200)
        target.write_text("# " + "x" * 300 + f"\n# {FILE}\n")
    else:
        spoil(target, how)
    assert route_code(module, work, uri) == "unreadable_configuration"


def test_recipients_are_found_for_a_project_placeholder(module, broker):
    uri, work = share(broker, "sops://secrets/{project}/{profile}.enc.yaml")
    (work / "secrets/p").mkdir(parents=True)
    (work / "secrets/p/dev.enc.yaml").write_text(f"sops:\n  age:\n    - recipient: {FILE}\n")
    route = routed(module, work, uri)
    assert route.exists and route.existing == (FILE,) and route.recipients == (RULES,)
    assert FILE in "\n".join(route.lines())


def test_a_new_file_with_nothing_naming_its_readers_is_refused(module, broker, monkeypatch):
    uri, work = share(broker, rules=False)
    for _, variable in module._KEY_SETTINGS:
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.delenv("SOPS_CONFIG", raising=False)
    assert route_code(module, work, uri) == "ambiguous_configuration"


def clear_key_settings(module, monkeypatch):
    for _, variable in module._KEY_SETTINGS:
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.delenv("SOPS_CONFIG", raising=False)


@pytest.mark.parametrize("rules", [
    "",
    "creation_rules: []\n",
    "creation_rules:\n  - path_regex: secrets/.*\n",
    "creation_rules:\n  - age: AGE_RECIPIENT_PLACEHOLDER\n",
    f"creation_rules:\n  - age: []  # {OTHER}\n",
    f"# age: {OTHER}\ncreation_rules: []\n",
    "creation_rules:\n  - kms: ''\n    pgp: []\n    gcp_kms:\n  - path_regex: x\n",
    "creation_rules:\n  - key_groups:\n      - age: []\n        pgp: null\n",
    "creation_rules:\n  - age: age1replacewithyourpublickeyfromagekeygen\n",
    f"creation_rules:\n  - age: age1{'x' * 58}\n",
    "creation_rules:\n  - age: ssh-ed25519 AAAA...\n",
    "creation_rules:\n  - kms: [ ]\n",
    '{"creation_rules": [{"kms": [ ], "pgp": ""}]}\n',
    "creation_rules:\n  - kms: ['']\n",
    "creation_rules:\n  - kms: |\n  - path_regex: x\n",
    "creation_rules:\n  - kms: !!null\n    pgp: !!str\n",
    "creation_rules:\n  - pgp: ' '\n",
    "creation_rules:\n  - pgp:\n      - ''\n",
    "creation_rules:\n  - kms: [{arn: ''}]\n",
    '{"creation_rules":[{"gcp_kms":[{"resource_id":""}]}]}\n',
    '{\n  "kms": [\n    {\n      "arn": "",\n      "role": ""\n    }\n  ]\n}\n',
])
def test_a_new_file_whose_rules_name_no_key_is_refused(module, broker, monkeypatch, rules):
    uri, work = share(broker, rules=False)
    clear_key_settings(module, monkeypatch)
    (work / ".sops.yaml").write_text(rules)
    assert route_code(module, work, uri) == "ambiguous_configuration"


@pytest.mark.parametrize("rules", [
    f"creation_rules:\n  - age: >-\n      {OTHER}\n",
    f"creation_rules:\n  - age: {synthetic_recipient('q', 'age1fido2-hmac', 40)}\n",
    # the example recipient from age's own documentation
    "creation_rules:\n  - age: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n",
    f"creation_rules:\n  - age: ssh-ed25519 AAAA{'C' * 64}\n",
    "creation_rules:\n  - kms: |\n      arn:aws:kms:synthetic\n",
    '{\n  "creation_rules": [\n    {\n      "kms": [\n        "synthetic"\n      ]\n'
    '    }\n  ]\n}\n',
    "creation_rules:\n  - kms: arn:aws:kms:synthetic\n",
    '{\n  "kms": [\n    {\n      "arn": "arn:aws:kms:synthetic"\n    }\n  ]\n}\n',
    "creation_rules:\n  - kms:\n      -\n        arn: synthetic\n",
    "creation_rules:\n  - kms: [{arn: 'arn:aws:kms:synthetic'}]\n",
    '{"creation_rules":[{"key_groups":[{"gcp_kms":[{"resource_id":"projects/p/x"}]}]}]}\n',
    "creation_rules:\n  - azure_keyvault: [{vaultUrl: 'https://v.invalid', key: k, version: v}]\n",
    f"creation_rules:\n  - pgp: '{'A' * 40}'\n",
    "creation_rules:\n  - key_groups:\n    - pgp:\n      - SYNTHETIC\n",
    "creation_rules:\n  - key_groups:\n      - gcp_kms:\n          - resource_id: synthetic\n",
    "creation_rules:\n- azure_keyvault:\n  - https://synthetic.invalid/keys/k\n",
    '{"creation_rules": [{"hc_vault_transit_uri": "https://synthetic.invalid/k"}]}\n',
    "creation_rules:\n  - hckms: synthetic\n",
])
def test_a_new_file_whose_rules_name_a_key_is_accepted(module, broker, monkeypatch, rules):
    uri, work = share(broker, rules=False)
    clear_key_settings(module, monkeypatch)
    (work / ".sops.yaml").write_text(rules)
    assert not routed(module, work, uri).exists


@pytest.mark.parametrize("variable, value, usable", [
    ("SOPS_AGE_RECIPIENTS", "AGE_RECIPIENT_PLACEHOLDER", False),
    ("SOPS_AGE_RECIPIENTS", OTHER, True),
    ("SOPS_AGE_RECIPIENTS", f"ssh-rsa AAAA{'B' * 64}", True),
    ("SOPS_KMS_ARN", "   ", False),
    ("SOPS_KMS_ARN", "synthetic-arn", True),
])
def test_a_key_setting_counts_only_when_it_names_a_key(module, broker, monkeypatch,
                                                       variable, value, usable):
    uri, work = share(broker, rules=False)
    clear_key_settings(module, monkeypatch)
    monkeypatch.setenv(variable, value)
    if usable:
        assert not routed(module, work, uri).exists
    else:
        assert route_code(module, work, uri) == "ambiguous_configuration"


@pytest.mark.parametrize("rules", [
    ",kms:" * 200_000,
    ",kms:[{" * 140_000,
    "kms: [\n" * 100_000 + "x" * 1_000_000,
    "{kms:" * 200_000,
    ",kms:[" * 170_000 + "\n" + " " * 1_000_000 + "x",
    ",kms:" + " " * 1_000_000,
    "age1-" * 200_000,
    ("age1" + "q" * 20 + " ") * 40_000,
], ids=["commas", "flow mappings", "opener lines", "braces", "open lists", "spaces", "hyphens", "bad recipients"])
def test_a_large_rules_file_is_judged_quickly(module, rules):
    started = time.monotonic()
    module._rules_name_a_key(rules)
    assert time.monotonic() - started < 20


def test_an_existing_file_keeps_its_readers_whatever_the_rules_say(module, broker, monkeypatch):
    uri, work = share(broker, rules=False)
    clear_key_settings(module, monkeypatch)
    (work / ".sops.yaml").write_text("creation_rules: []\n")
    (work / "secrets").mkdir()
    (work / "secrets/dev.enc.yaml").write_text(f"sops:\n  age:\n    - recipient: {FILE}\n")
    assert routed(module, work, uri).existing == (FILE,)


def test_preflight_does_not_pass_a_new_share_nobody_can_read(fx):
    (fx.tmp / ".sops.yaml").write_text("creation_rules: []\n")
    r = fx.run(fx.sops("--secret", "A=a", "--preflight"))
    assert r.returncode == 1 and "Preflight passed" not in r.stdout
    assert not fx.calls("set")


@pytest.mark.parametrize("uri", [
    "sops://secrets/{key}.yaml", "sops://secrets/%64ev.yaml", "sops://secrets/dev.yaml#x",
    "sops://~/dev.yaml", "sops://dev.yaml?format=yaml&format=json", "sops://dev.yaml?broken",
])
def test_a_store_address_with_an_uncertain_meaning_is_refused(module, broker, uri):
    _, work = share(broker)
    assert route_code(module, work, uri) == "ambiguous_configuration"


@pytest.mark.parametrize("source", ["address", "environment"])
def test_key_settings_that_override_the_rules_are_shown(module, broker, monkeypatch, source):
    uri, work = share(broker)
    if source == "address":
        uri += f"?age_recipients={OTHER}&kms_arn=synthetic-arn"
    else:
        monkeypatch.setenv("SOPS_AGE_RECIPIENTS", OTHER)
        monkeypatch.setenv("SOPS_KMS_ARN", "synthetic-arn")
    shown = "\n".join(routed(module, work, uri).lines())
    assert f"SOPS_AGE_RECIPIENTS={OTHER}" in shown and "SOPS_KMS_ARN (set)" in shown
    assert "synthetic-arn" not in shown


def test_a_rules_file_named_by_the_address_is_the_one_shown(module, broker):
    uri, work = share(broker)
    (work / "other.yaml").write_text(f"creation_rules:\n  - age: {OTHER}\n")
    assert routed(module, work, uri + "?sops_config=other.yaml").recipients == (OTHER,)
    assert route_code(module, work, uri + "?sops_config=absent.yaml") \
        == "unreadable_configuration"
    assert route_code(module, work, uri + "?sops_config=../broker-state/r.yaml") \
        == "broker_storage"


def test_changed_rules_or_a_new_file_change_the_route(module, broker):
    uri, work = share(broker)
    first = routed(module, work, uri)
    assert routed(module, work, uri) == first
    with (work / ".sops.yaml").open("a") as f:
        f.write("# changed\n")
    second = routed(module, work, uri)
    assert second != first
    (work / "secrets").mkdir()
    (work / "secrets/dev.enc.yaml").write_text("synthetic\n")
    assert routed(module, work, uri) != second


# --- redaction -------------------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    f"bad input {VALUE}", f"near '{VALUE[:8]}'", f"...{VALUE[-8:]}", f"x{VALUE[5:15]}y"])
def test_error_text_holding_part_of_a_value_is_withheld(module, text):
    assert module.safe_detail(text, ["unrelated-value", VALUE]).startswith("(error text withheld")


def test_error_text_without_a_value_passes_through(module):
    assert module.safe_detail("database is locked", [VALUE]) == "database is locked"
    assert module.safe_detail("code q7", ["q7"]).startswith("(error text withheld")


# --- Linux desktop clipboard tools (stubs only; PATH holds nothing but the stub directory) ------

# One stub plays wl-paste, wl-copy, xclip and xsel. It keeps the content and the offered types
# apart, as a real selection does, and logs each call as a JSON line: "list" (types, before any
# write), "verify" (types, after a write), "read" (content), "write", "serving".
DESKTOP_STUB = r'''
import json, os, signal, sys, time
name, argv, cfg = os.path.basename(sys.argv[0]), sys.argv[1:], os.environ.get
clip, log_path = cfg("STUB_CLIP"), cfg("STUB_CLIPLOG")
types, written = clip + ".types", log_path + ".written"
def note(op, **more):
    with open(log_path, "a") as log:
        log.write(json.dumps({"tool": name, "argv": argv, "op": op, **more}) + "\n")
def cancel(stage):  # a harness cancel that arrives while this step runs
    wanted, _, number = cfg("STUB_SIGNAL", "").partition(":")
    if wanted == stage:
        os.kill(os.getppid(), int(number))
        time.sleep(0.2)
def put(data, offered):
    with open(clip, "wb") as f:
        f.write(data)
    with open(types, "w") as f:
        f.write(offered)
if name == "xsel":
    note("xsel")
elif name == "wl-copy" or "-in" in argv:
    kind, data, mode = argv[-1], sys.stdin.buffer.read(), cfg("STUB_WRITE", "")
    if name == "wl-copy":
        assert argv == ["--type", kind]
        offered = kind + "\ntext/plain\nUTF8_STRING\n"
    else:
        assert argv == ["-selection", "clipboard", "-in", "-target", kind]
        offered = "TARGETS\n" + kind + "\n"
    note("write", kind=kind, own_session=os.getsid(0) == os.getpid(),
         blocked=sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, [])))
    open(written, "w").close()
    cancel("write")
    if mode == "hang":
        time.sleep(30)
    if mode == "fail":
        sys.exit(1)
    if mode == "ignore":
        sys.exit(0)
    if mode != "late":
        put(data, offered)
    child = os.fork()  # the process the real tools leave behind, holding its standard streams
    if child:
        note("serving", pid=child)
        sys.exit(0)
    if mode == "late":  # xclip can exit before the process it leaves owns the selection
        time.sleep(0.4)
        put(data, offered)
    time.sleep(30)
else:
    listing = "--list-types" in argv or argv[-1] == "TARGETS"
    stage = ("verify" if os.path.exists(written) else "list") if listing else "read"
    with open(clip, "rb") as f:
        out = f.read()
    if listing and cfg("STUB_LIST") != "content":  # "content": an owner that ignores the target
        if os.path.exists(types):
            with open(types, "rb") as f:
                out = f.read()
        elif out:  # what a copy made by a person offers
            out = b"text/plain\nUTF8_STRING\n"
    note(stage, got=out.decode())
    cancel(stage)
    if cfg("STUB_HANG") == stage:
        time.sleep(30)
    if cfg("STUB_FAIL") == stage:
        sys.exit("synthetic failure")
    if not out:
        sys.exit("nothing is copied")
    sys.stdout.buffer.write(out)
'''

SESSIONS = {"wayland": ({"WAYLAND_DISPLAY": "stub-0"}, ("wl-paste", "wl-copy")),
            "xclip": ({"DISPLAY": ":stub"}, ("xclip",))}
EVERY_TOOL = ("wl-paste", "wl-copy", "xclip", "xsel")
COMMANDS = {"wayland": "printf cleared | wl-copy >/dev/null 2>&1",
            "xclip": "printf cleared | xclip -selection clipboard >/dev/null 2>&1"}
MARK = "secrets-collect: clipboard cleared by the run for A at "
MARK_TYPE = re.compile(r"text/x-secrets-collect-marker;name=A;"
                       r"at=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}")
CANCELS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Desktop:
    def __init__(self, fx, session, tools, pasteboard=False):
        self.fx = fx
        if not pasteboard:
            for name in ("pbpaste", "pbcopy"):
                (fx.bin / name).unlink()
        for name in tools:
            fx.script(name, f"#!{sys.executable}\n{DESKTOP_STUB}")
        self.log = fx.tmp / "clipboard.jsonl"
        self.types = Path(f"{fx.clip}.types")
        fx.env.update(session, PATH=str(fx.bin), STUB_CLIP=str(fx.clip),
                      STUB_CLIPLOG=str(self.log), TEST_PLATFORM="linux")

    def copy(self, text):
        """A person copies `text`."""
        self.fx.clip.write_text(text)
        self.types.unlink(missing_ok=True)

    def ops(self, *wanted):
        if not self.log.exists():
            return []
        found = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [o for o in found if not wanted or o["op"] in wanted]

    def steps(self):
        """The operations in order, with a run of repeated type checks counted once."""
        steps = []
        for o in self.ops("list", "read", "write", "verify"):
            if not (o["op"] == "verify" and steps[-1:] == ["verify"]):
                steps.append(o["op"])
        return steps

    def collect(self, label, length=LEN, name="A", **extra):
        """One run; the operation log then holds this run only."""
        self.stop()
        for path in (self.log, Path(f"{self.log}.written")):
            path.unlink(missing_ok=True)
        self.fx.receipt = self.fx.private / f"{label}.json"
        return self.fx.run(self.fx.sops(*clip_args(name, length)), **extra)

    def stop(self):
        for served in self.ops("serving"):
            with contextlib.suppress(ProcessLookupError):
                os.kill(served["pid"], signal.SIGKILL)


@pytest.fixture
def desktop(fx):
    made = []

    def make(kind=None, session=None, tools=None, pasteboard=False):
        if kind:
            session, tools = SESSIONS[kind]
        made.append(Desktop(fx, session, tools, pasteboard))
        return made[-1]

    yield make
    for d in made:
        d.stop()


@pytest.mark.parametrize("mode", ["", "late"])
@pytest.mark.parametrize("kind", SESSIONS)
def test_linux_desktop_reads_once_and_confirms_from_the_type_list(fx, desktop, kind, mode):
    d = desktop(kind)
    r = d.collect("stored", STUB_WRITE=mode)
    assert r.returncode == 0, r.stderr
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["clipboard"]) == ("stored", "cleared")
    assert fx.calls("set")[0]["stdin"] == VALUE
    assert fx.clip.read_text().startswith(MARK)  # what a person's paste now gives
    assert d.steps() == ["list", "read", "write", "verify"]
    assert [o["got"] for o in d.ops("read")] == [VALUE]
    written = d.ops("write")[0]
    assert MARK_TYPE.fullmatch(written["kind"])
    for o in d.ops("list", "verify"):
        assert VALUE not in o["got"]
        assert o["argv"] == (["--list-types"] if kind == "wayland" else
                             ["-selection", "clipboard", "-out", "-target", "TARGETS"])
    for o in d.ops("read", "write"):
        if kind == "xclip":
            assert o["argv"][:2] == ["-selection", "clipboard"]
        assert not {"-p", "--primary", "primary"} & set(o["argv"])
    # outside this run's process group, and still killable
    assert written["own_session"]
    assert not set(CANCELS) & set(written["blocked"])
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())


@pytest.mark.parametrize("kind", SESSIONS)
def test_linux_next_run_knows_the_sentinel_from_its_type_alone(fx, desktop, kind):
    d = desktop(kind)
    assert d.collect("first").returncode == 0
    for name, words in (("A", "an earlier run for A consumed the copy at"),
                        ("B", "the run for A consumed a copy at")):
        r = d.collect(f"stale-{name}", name=name)
        assert r.returncode == 1 and words in r.stdout, r.stdout + r.stderr
        assert d.steps() == ["list"]  # no content asked for, nothing overwritten
        assert fx.read_receipt()["clipboard"] == "unchanged"
    # A clipboard manager may keep the text and drop the type: one read, of the sentinel
    d.types.unlink()
    r = d.collect("kept")
    assert r.returncode == 1 and "an earlier run for A consumed the copy at" in r.stdout
    assert d.steps() == ["list", "read"]
    assert d.ops("read")[0]["got"].startswith(MARK)
    assert len(fx.calls("set")) == 1  # the log of calls is shared: only the first run stored


@pytest.mark.parametrize("kind", SESSIONS)
@pytest.mark.parametrize("failure, why, cleared_anyway", [
    ({"STUB_WRITE": "fail"}, "CalledProcessError", False),
    ({"STUB_WRITE": "ignore"}, "ClearUnverified", False),
    ({"STUB_WRITE": "ignore", "STUB_LIST": "content"}, "ClearUnverified", False),
    ({"STUB_WRITE": "hang", "TEST_CLIPBOARD_TIMEOUT": "1"}, "TimeoutExpired", False),
    ({"STUB_FAIL": "verify"}, "ClearUnverified", True),
    ({"STUB_HANG": "verify", "TEST_CLIPBOARD_TIMEOUT": "1"}, "TimeoutExpired", True),
], ids=["write-fails", "silent-failure", "owner-answers-with-content", "write-hangs",
        "type-check-fails", "type-check-hangs"])
def test_linux_overwrite_that_is_not_confirmed_exits_3_after_one_read(fx, desktop, kind, failure,
                                                                      why, cleared_anyway):
    d = desktop(kind)
    r = d.collect("unconfirmed", **failure)
    assert r.returncode == 3, r.stderr
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["clipboard"]) == ("stored", "not_cleared")
    assert f"NOT cleared ({why}); overwrite it yourself: `{COMMANDS[kind]}`" in r.stderr
    assert "pbcopy" not in r.stdout + r.stderr
    steps = d.steps()
    assert steps.count("read") == 1 and steps[:3] == ["list", "read", "write"]
    assert fx.clip.read_text().startswith(MARK) if cleared_anyway else (
        fx.clip.read_text() == VALUE)
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())


@pytest.mark.parametrize("kind", SESSIONS)
@pytest.mark.parametrize("failure, why, reads", [
    ({"STUB_FAIL": "list"}, "CalledProcessError", 0),
    ({"STUB_FAIL": "read"}, "CalledProcessError", 1),
    ({"STUB_HANG": "list"}, "TimeoutExpired", 0),
    ({"STUB_HANG": "read"}, "TimeoutExpired", 1),
], ids=["list-fails", "read-fails", "list-hangs", "read-hangs"])
def test_linux_read_failure_or_timeout_leaves_the_clipboard(fx, desktop, kind, failure, why,
                                                            reads):
    d = desktop(kind)
    r = d.collect("unread", TEST_CLIPBOARD_TIMEOUT="1", **failure)
    assert r.returncode == 1 and f"could not read the clipboard: {why}" in r.stderr, r.stderr
    assert len(d.ops("read")) == reads and not d.ops("write", "verify")
    assert not fx.calls("set") and fx.clip.read_text() == VALUE
    assert fx.read_receipt()["clipboard"] == "not_cleared"
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())


@pytest.mark.parametrize("kind", SESSIONS)
@pytest.mark.parametrize("stage", ["list", "read", "write", "verify"])
@pytest.mark.parametrize("sig", CANCELS, ids=lambda s: s.name)
def test_linux_cancel_at_each_step_clears_and_never_reads_twice(fx, desktop, kind, stage, sig):
    d = desktop(kind)
    r = d.collect("cancelled", STUB_SIGNAL=f"{stage}:{int(sig)}")
    assert r.returncode == 130, r.stdout + r.stderr
    assert len(d.ops("read")) == (0 if stage == "list" else 1)
    assert len(d.ops("write")) == 1 and "NOT cleared" not in r.stderr
    assert fx.clip.read_text().startswith(MARK)
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["reason"], receipt["clipboard"]) == (
        "nothing_stored", "cancelled", "cleared")
    assert not fx.calls("set")
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())


@pytest.mark.parametrize("kind", SESSIONS)
@pytest.mark.parametrize("sig", CANCELS, ids=lambda s: s.name)
def test_linux_cancel_during_a_silently_failed_overwrite_still_warns(fx, desktop, kind, sig):
    d = desktop(kind)
    r = d.collect("both", STUB_WRITE="ignore", STUB_SIGNAL=f"write:{int(sig)}")
    assert r.returncode == 130, r.stdout + r.stderr
    assert "NOT cleared (ClearUnverified)" in r.stderr
    assert len(d.ops("read")) == 1 and fx.clip.read_text() == VALUE and not fx.calls("set")
    assert fx.read_receipt()["clipboard"] == "not_cleared"
    assert_no_value(r.stdout + r.stderr + fx.receipt.read_text())


@pytest.mark.parametrize("kind", SESSIONS)
def test_linux_wrong_length_empty_and_retry(fx, desktop, kind):
    d = desktop(kind)
    r = d.collect("length", length=LEN + 1)
    assert r.returncode == 1 and not fx.calls("set")
    assert (fx.read_receipt()["reason"], fx.read_receipt()["clipboard"]) == (
        "validation_failed", "cleared")
    assert len(d.ops("read")) == 1
    d.copy("")
    r = d.collect("empty")
    assert r.returncode == 1 and not fx.calls("set")
    assert "could not read the clipboard: CalledProcessError" in r.stderr
    receipt = fx.read_receipt()
    assert (receipt["outcome"], receipt["reason"], receipt["clipboard"]) == (
        "nothing_stored", "input_failed", "not_cleared")
    assert d.steps() == ["list"]
    d.copy(VALUE)
    r = d.collect("retry")
    assert r.returncode == 0, r.stderr
    assert fx.read_receipt()["clipboard"] == "cleared" and len(fx.calls("set")) == 1
    assert len(d.ops("read")) == 1


@pytest.mark.parametrize("session, tools", [
    ({}, EVERY_TOOL),
    ({"WAYLAND_DISPLAY": "", "DISPLAY": ""}, EVERY_TOOL),
    ({"DISPLAY": ":stub"}, ("wl-paste", "wl-copy")),
    ({"DISPLAY": ":stub"}, ("xsel",)),
    ({"DISPLAY": ":stub"}, ()),
    ({"WAYLAND_DISPLAY": "stub-0", "DISPLAY": ":stub"}, ("xclip", "xsel", "wl-paste")),
], ids=["headless", "empty-variables", "x11-wayland-tools-only", "xsel-only", "no-tool",
        "wayland-incomplete"])
@pytest.mark.parametrize("preflight", [[], ["--preflight"]], ids=["collect", "preflight"])
def test_linux_without_a_usable_clipboard_refuses_before_reading(fx, desktop, session, tools,
                                                                 preflight):
    # commands named pbpaste and pbcopy are on PATH, and are not a clipboard outside macOS
    d = desktop(session=session, tools=tools, pasteboard=True)
    r = fx.run([*fx.sops(*clip_args()), *preflight])
    assert r.returncode == 2, r.stderr
    assert "nothing was read" in r.stderr and "in your own terminal" in r.stderr
    assert "copy something harmless over it" in r.stderr and "pbcopy)" not in r.stderr
    assert not d.ops() and not fx.calls() and not fx.receipt.exists()
    assert fx.clip.read_text() == VALUE


@pytest.mark.parametrize("platform, session, tools, expected", [
    ("linux", {"WAYLAND_DISPLAY": "w", "DISPLAY": ":0"}, EVERY_TOOL, "wl-paste"),
    ("linux", {"DISPLAY": ":0"}, EVERY_TOOL, "xclip"),
    ("linux", {"DISPLAY": ":0"}, (*EVERY_TOOL, "pbpaste", "pbcopy"), "xclip"),
    ("linux", {}, (*EVERY_TOOL, "pbpaste", "pbcopy"), None),
    ("linux", {"DISPLAY": ":0"}, ("wl-paste", "wl-copy", "xsel"), None),
    ("darwin", {"WAYLAND_DISPLAY": "w", "DISPLAY": ":0"}, (*EVERY_TOOL, "pbpaste", "pbcopy"),
     "pbpaste"),
    ("darwin", {}, ("pbpaste", "pbcopy"), "pbpaste"),
    ("darwin", {"DISPLAY": ":0"}, ("pbpaste", "xclip"), None),
])
def test_clipboard_tool_choice_and_lock_directory(module, tmp_path, monkeypatch, platform,
                                                  session, tools, expected):
    for name in tools:
        (tmp_path / name).write_text("#!/bin/sh\n")
        (tmp_path / name).chmod(0o700)
    for name in ("WAYLAND_DISPLAY", "DISPLAY", "SECRETS_COLLECT_LOCK_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name, value in session.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(module, "PLATFORM", platform)
    monkeypatch.setattr(module, "pwd", types.SimpleNamespace(
        getpwuid=lambda uid: types.SimpleNamespace(pw_dir=str(tmp_path))))
    tool = module.clipboard_tool()
    assert (tool and tool.read[0]) == expected
    cache = ("Library", "Caches") if platform == "darwin" else (".cache",)
    assert module.lock_path() == str(tmp_path.joinpath(*cache, "secrets-collect.lock"))
