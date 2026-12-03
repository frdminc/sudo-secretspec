"""Guarded mode tests with a disposable share and optionally real static Linux SOPS."""

import fcntl
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from test_secrets_collect_destinations import (
    Fixture, SCRIPT, VALUES, assert_no_value, synthetic_recipient, typed_answers, typed_args,
)


spec = importlib.util.spec_from_file_location("guarded_test_collector", SCRIPT)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


MANIFEST = """[project]
name = "example"
revision = "1.0"

[providers]
archive = "sops://encrypted/{project}.{profile}.json?sops_config=.sops.yaml"

[profiles.staging]
A = { description = "Synthetic first value", providers = ["archive"] }
B = { description = "Synthetic second value", providers = ["archive"] }
"""


def test_checks_native_public_formats_without_age():
    classic = synthetic_recipient("q")
    pq = synthetic_recipient("q", "age1pq", 1946)
    assert collector._guard_recipients([classic, pq]) == {classic, pq}
    for entries in ([classic, classic], [classic[:-1]], [pq[:-1] + ("q" if pq[-1] != "q" else "p")],
                    [synthetic_recipient("q", "age1tag", 53)], ["ssh-ed25519 fixture"], []):
        with pytest.raises(collector.PreflightError):
            collector._guard_recipients(entries)


def test_guarded_manifest_starts_from_the_requested_project_profile_and_alias():
    destination = collector.Destination("sops", "/fixture/secretspec.toml", "staging", "archive", True)
    project, uri, target = collector._guard_manifest(destination, MANIFEST.encode(), ["A", "B"])
    assert (project, target) == ("example", "encrypted/example.staging.json")
    assert uri.endswith("?sops_config=.sops.yaml")
    for manifest in (MANIFEST.replace("archive = ", "cache = "),
                     MANIFEST.replace("sops_config=.sops.yaml", "format=yaml"),
                     MANIFEST.replace('revision = "1.0"', 'extends = ["other.toml"]'),
                     MANIFEST.replace('providers = ["archive"]', 'providers = ["different"]')):
        with pytest.raises(collector.PreflightError):
            collector._guard_manifest(destination, manifest.encode(), ["A"])


@pytest.mark.parametrize("marker", ["directory", "gitfile"])
def test_trusted_inputs_must_be_outside_every_enclosing_checkout(tmp_path, monkeypatch, marker):
    outer = tmp_path / "checkout"
    share = outer / "nested" / "share"
    share.mkdir(parents=True)
    (outer / ".git").mkdir()
    nested_marker = share / ".git"
    if marker == "gitfile":
        nested_marker.write_text("gitdir: fixture/metadata\n")
    else:
        nested_marker.mkdir()
    outside = tmp_path / "operator"
    outside.mkdir()
    independent = tuple(outside / name for name in ("approved", "identity", "sops"))
    for path in independent:
        path.write_text("disposable fixture\n")
    monkeypatch.setattr(collector, "BROKER_CONFIGS", ())
    collector._guard_independent_paths(share, independent)
    for index, path in enumerate(independent):
        inside = outer / path.name
        inside.write_text("disposable checkout fixture\n")
        link = outside / f"{path.name}-shortcut"
        link.symlink_to(inside)
        for candidate in (inside, link):
            inputs = (*independent[:index], candidate, *independent[index + 1:])
            with pytest.raises(collector.PreflightError, match="all enclosing checkouts"):
                collector._guard_independent_paths(share, inputs)


def test_guarded_receipt_refuses_a_symlinked_parent(tmp_path):
    tmp_path = tmp_path.resolve()
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(parent, target_is_directory=True)
    data = collector.Progress(["A"], collector.Destination("sops")).as_dict()
    with contextlib.ExitStack() as resources, pytest.raises(ValueError, match="trusted guarded receipt"):
        collector.GuardedReceipt.create(str(alias / "receipt.json"), data, resources)
    assert not list(parent.iterdir())


def test_guarded_receipt_pins_its_directory_and_reports_last_trusted_status(tmp_path, monkeypatch, capsys):
    tmp_path = tmp_path.resolve()
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    path = parent / "receipt.json"
    state = collector.Progress(["A", "B"], collector.Destination("sops"))
    with contextlib.ExitStack() as resources:
        receipt = collector.GuardedReceipt.create(str(path), state.as_dict(), resources)
        replace = os.replace
        replacements = []

        def observe(source, target, **options):
            replacements.append((source, target, options))
            return replace(source, target, **options)

        monkeypatch.setattr(collector.os, "replace", observe)
        state.receipt = receipt
        state.status["A"] = "stored"
        assert state.save()
        [(temporary, filename, options)] = replacements
        assert temporary.startswith(".receipt-") and filename == "receipt.json"
        assert options == {"src_dir_fd": receipt.directory, "dst_dir_fd": receipt.directory}
        original = path.read_bytes()
        moved = parent.rename(tmp_path / "moved")
        parent.mkdir(mode=0o700)
        state.status["B"] = "unknown"
        assert not state.save()
        assert "Last trusted receipt statuses: A=stored, B=pending" in capsys.readouterr().err
        assert not path.exists() and (moved / path.name).read_bytes() == original
        assert len(replacements) == 1


@pytest.fixture
def guarded(tmp_path):
    if sys.platform != "linux" or os.geteuid() == 0:
        pytest.skip("guarded write rehearsal needs an unprivileged Linux process")
    sops_path = os.getenv("GUARDED_TEST_SOPS")
    keygen = os.getenv("GUARDED_TEST_AGE_KEYGEN")
    digest = os.getenv("GUARDED_TEST_SOPS_SHA256")
    if not sops_path or not keygen or not digest:
        pytest.skip("supply checksum-verified static SOPS and age-keygen with GUARDED_TEST_*")
    fx = Fixture(tmp_path)
    fx.share = tmp_path / "share"
    (fx.share / "encrypted").mkdir(parents=True)
    fx.manifest = fx.share / "secretspec.toml"
    fx.manifest.write_text(MANIFEST)
    fx.rule = fx.share / ".sops.yaml"
    fx.target = fx.share / "encrypted/example.staging.json"
    fx.approval = fx.private / "approved"
    fx.identity = fx.private / "identity"
    fx.sops_path = fx.private / "sops"
    shutil.copyfile(sops_path, fx.sops_path)
    fx.sops_path.chmod(0o700)
    assert hashlib.sha256(fx.sops_path.read_bytes()).hexdigest() == digest
    fx.digest = digest

    def invoke(*argv, data=None, identity=None, check=True):
        env = {"HOME": str(fx.private), "PATH": "/usr/bin:/bin",
               "SOPS_AGE_KEY_FILE": str(identity or fx.identity)}
        proc = subprocess.run(argv, cwd=fx.share, input=data, env=env, timeout=30, capture_output=True)
        if check and proc.returncode:
            pytest.fail(f"disposable {Path(argv[0]).name} command exited {proc.returncode}")
        return proc

    def setup(kinds):
        readers = []
        for i, pq in enumerate(kinds):
            identity = fx.identity if i == 0 else fx.private / "other-identity"
            invoke(keygen, f"-pq={'true' if pq else 'false'}", "-o", identity)
            readers.append(invoke(keygen, "-y", identity).stdout.decode("ascii").strip())
        fx.approval.write_text("\n".join(readers) + "\n")
        fx.rule.write_text("creation_rules:\n  - path_regex: '^encrypted/example\\.staging\\.json$'\n"
                           f"    age: '{','.join(readers)}'\n")
        ciphertext = invoke(fx.sops_path, "encrypt", "--filename-override", str(fx.target),
                             "--input-type", "json", "--output-type", "json",
                             data=b'{"UNCHANGED":"synthetic fixture"}').stdout
        fx.target.write_bytes(ciphertext)
        for path in (fx.manifest, fx.rule, fx.approval, fx.target):
            path.chmod(0o600)
        fx.env["SOPS_AGE_KEY_FILE"] = str(fx.identity)
        fx.script("sops", "#!/bin/sh\nexit 99\n")
        return ciphertext

    def args(*more):
        return ["--destination", "sops", "--manifest", str(fx.manifest), "--profile", "staging",
                "--provider", "archive", "--receipt", str(fx.receipt),
                "--approved-recipients", str(fx.approval), "--sops-binary", str(fx.sops_path),
                "--sops-sha256", fx.digest, *more]

    return fx, setup, args, invoke


@pytest.mark.parametrize("kinds", [(False,), (True,), (False, True)])
def test_hidden_prompt_collector_writes_through_real_sops(guarded, kinds):
    fx, setup, args, invoke = guarded
    setup(kinds)
    rc, transcript = fx.type(args(*typed_args("A", "B")), typed_answers("A", "B"))
    assert rc == 0, transcript
    assert_no_value(transcript, *VALUES.values())
    assert fx.statuses() == {"A": "stored", "B": "stored"}
    assert_no_value(fx.receipt.read_text(), *VALUES.values())
    for identity in (fx.identity, fx.private / "other-identity") if len(kinds) > 1 else (fx.identity,):
        clear = json.loads(invoke(fx.sops_path, "decrypt", fx.target, identity=identity).stdout)
        assert clear == {"UNCHANGED": "synthetic fixture", "A": VALUES["A"], "B": VALUES["B"]}
    assert {rec["recipient"] for rec in json.loads(fx.target.read_bytes())["sops"]["age"]} == set(
        fx.approval.read_text().splitlines())
    assert not list(fx.target.parent.glob(".secrets-collect-*"))


@pytest.mark.parametrize(("change", "message"), [
    ("missing", "encrypted target does not exist"),
    ("duplicate", "distinct approved recipients"),
    ("mismatch", "creation rule readers differ"),
    ("selector", "one exact-path age-only creation rule"),
    ("key-group", "does not support extra key types"),
    ("plugin-recipient", "Expected native X25519"),
    ("wrong-route", "needs a relative JSON URI"),
    ("insecure-tool", "not a trusted regular file"),
    ("identity-mode", "Clear SOPS, age and loader overrides"),
    ("non-elf-tool", "digest or native static Linux format did not match"),
    ("bad-digest", "digest or native static Linux format did not match"),
])
def test_refusals_before_the_terminal_prompt(guarded, change, message):
    fx, setup, args, _ = guarded
    original = setup((False,))
    extra = {}
    if change == "missing":
        fx.target.unlink()
    elif change == "duplicate":
        fx.approval.write_text(fx.approval.read_text() * 2)
    elif change == "mismatch":
        fx.approval.write_text(synthetic_recipient("q") + "\n")
    elif change == "selector":
        fx.rule.write_text(fx.rule.read_text() + "    encrypted_regex: A\n")
    elif change == "key-group":
        doc = json.loads(original)
        doc["sops"]["key_groups"] = []
        fx.target.write_text(json.dumps(doc))
    elif change == "plugin-recipient":
        fx.approval.write_text(synthetic_recipient("q", "age1tag", 53) + "\n")
    elif change == "wrong-route":
        fx.manifest.write_text(MANIFEST.replace("sops://", "dotenv://"))
    elif change == "insecure-tool":
        fx.sops_path.chmod(0o720)
    elif change == "identity-mode":
        extra["SOPS_AGE_KEY_CMD"] = "unused stand-in"
    elif change == "non-elf-tool":
        fx.sops_path.write_bytes(b"synthetic non-executable format")
        fx.digest = hashlib.sha256(fx.sops_path.read_bytes()).hexdigest()
    else:
        fx.digest = "0" * 64
    before = fx.target.read_bytes() if fx.target.exists() else None
    result, transcript = fx.type(args(*typed_args("A")), [], **extra)
    assert result == 1 and "PREFLIGHT FAILED" in transcript and message in transcript
    assert "value for A:" not in transcript
    assert fx.read_receipt()["outcome"] == "preflight_failed"
    assert (fx.target.read_bytes() if fx.target.exists() else None) == before


def test_missing_declaration_keeps_its_per_secret_receipt_status(guarded):
    fx, setup, args, _ = guarded
    before = setup((False,))
    result = fx.run(args(*typed_args("A", "C"), "--preflight"))
    assert result.returncode == 1
    assert fx.read_receipt()["reason"] == "not_declared"
    assert fx.statuses() == {"A": "not_stored", "C": "not_declared"}
    assert fx.target.read_bytes() == before


@pytest.mark.parametrize("change", ["manifest", "rule", "approval", "ciphertext"])
def test_rechecks_the_confirmed_inputs_before_storing(guarded, change):
    fx, setup, args, _ = guarded
    before = setup((False,))

    def edit_then_confirm():
        if change == "manifest":
            fx.manifest.write_text(MANIFEST + "\n# local edit\n")
        elif change == "rule":
            fx.rule.write_bytes(b"# local edit\n" + fx.rule.read_bytes())
        elif change == "approval":
            fx.approval.write_bytes(fx.approval.read_bytes().replace(b"\n", b"\r\n"))
        else:
            fx.target.write_bytes(before + b"\n")
        return b"y\n"

    rc, transcript = fx.type(args(*typed_args("A")), typed_answers("A", confirm=edit_then_confirm))
    assert rc == 1 and "confirmed guarded inputs changed" in transcript
    assert_no_value(transcript)
    assert fx.read_receipt()["reason"] == "guarded_sops_changed"
    assert fx.target.read_bytes() == (before + b"\n" if change == "ciphertext" else before)


def test_receipt_directory_change_stops_guarded_publication(guarded):
    fx, setup, args, _ = guarded
    original = setup((False,))
    moved = fx.tmp / "relocated"
    # Only the receipt directory moves; the approvals, binary and identity stay put.
    receipt_parent = fx.tmp / "receipts"
    receipt_parent.mkdir(mode=0o700)
    fx.receipt = receipt_parent / "receipt.json"

    def move_receipt_then_confirm():
        receipt_parent.rename(moved)
        receipt_parent.mkdir(mode=0o700)
        return b"y\n"

    rc, transcript = fx.type(args(*typed_args("A")), typed_answers("A", confirm=move_receipt_then_confirm))
    assert rc == 1 and "Last trusted receipt statuses: A=pending" in transcript
    assert "NOT storing A" in transcript
    assert_no_value(transcript)
    assert fx.target.read_bytes() == original
    assert not fx.receipt.exists()
    assert json.loads((moved / fx.receipt.name).read_bytes())["secrets"] == [{"name": "A", "status": "pending"}]


def test_rechecks_the_pinned_receipt_after_staging(guarded, monkeypatch, capsys):
    fx, setup, _, _ = guarded
    original = setup((True,))
    parent = fx.tmp / "receipts"
    parent.mkdir(mode=0o700)
    monkeypatch.setattr(collector, "BROKER_CONFIGS", ())
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(fx.identity))
    dest = collector.Destination("sops", str(fx.manifest), "staging", "archive", True)
    progress = collector.Progress(["A"], dest)
    opts = SimpleNamespace(approved_recipients=fx.approval, sops_binary=fx.sops_path, sops_sha256=fx.digest)
    with contextlib.ExitStack() as resources:
        receipt = collector.GuardedReceipt.create(str(parent / "receipt.json"), progress.as_dict(), resources)
        progress.receipt = receipt
        progress.status["A"] = "unknown"
        assert progress.save()
        writer = collector.GuardedSops(dest, opts, ["A"], resources)
        sops = writer._sops

        def relocate_after_recheck(operation, *args, **kwargs):
            result = sops(operation, *args, **kwargs)
            if operation == "staged recheck":
                parent.rename(fx.tmp / "relocated")
                parent.mkdir(mode=0o700)
            return result

        monkeypatch.setattr(writer, "_sops", relocate_after_recheck)
        with pytest.raises(collector.StoreError) as error:
            writer.store("A", VALUES["A"], receipt)
        assert not error.value.unknown and fx.target.read_bytes() == original
        assert not progress.save()
        assert "Last trusted receipt statuses: A=unknown" in capsys.readouterr().err
        assert not list(parent.iterdir())


def test_refused_staged_write_leaves_prior_publication_intact(guarded, monkeypatch):
    fx, setup, _, invoke = guarded
    setup((False,))
    monkeypatch.setattr(collector, "BROKER_CONFIGS", ())
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(fx.identity))
    opts = SimpleNamespace(approved_recipients=fx.approval, sops_binary=fx.sops_path, sops_sha256=fx.digest)
    dest = collector.Destination("sops", str(fx.manifest), "staging", "archive", True)
    with contextlib.ExitStack() as resources:
        writer = collector.GuardedSops(dest, opts, ["A", "B"], resources)
        writer.store("A", VALUES["A"])
        after_first = fx.target.read_bytes()
        sops = writer._sops

        def fail_write(operation, *args, **kwargs):
            if operation == "write":
                raise OSError("synthetic staged write failure")
            return sops(operation, *args, **kwargs)

        monkeypatch.setattr(writer, "_sops", fail_write)
        with pytest.raises(collector.StoreError) as error:
            writer.store("B", VALUES["B"])
        assert not error.value.unknown
        assert fx.target.read_bytes() == after_first
    clear = json.loads(invoke(fx.sops_path, "decrypt", fx.target).stdout)
    assert clear == {"UNCHANGED": "synthetic fixture", "A": VALUES["A"]}
    assert not list(fx.target.parent.glob(".secrets-collect-*"))


def test_another_guarded_writer_holds_the_publication_lock(guarded):
    fx, setup, args, _ = guarded
    before = setup((False,))
    fd = os.open(fx.target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rc, transcript = fx.type(args(*typed_args("A")), typed_answers("A"))
    finally:
        os.close(fd)
    assert rc == 1 and fx.statuses() == {"A": "not_stored"}
    assert "Another guarded writer holds the target lock" in transcript
    assert_no_value(transcript)
    assert fx.target.read_bytes() == before
