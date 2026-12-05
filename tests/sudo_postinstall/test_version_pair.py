"""Interrupted upgrades against the disposable CI boundary only."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import CLIENT, CONFIG, REASON, audit_tip, run

PREFIX = Path("/opt/sudo-secretspec-test")
BROKER = PREFIX / "libexec/sudo-secretspec"
OLD_VERSION = "0.21.1-sudo.13"

pytestmark = pytest.mark.skipif(
    os.environ.get("SUDO_SECRETSPEC_TEST_VERSION_PAIR") != "1",
    reason="requires the isolated install-to-purge CI runner",
)


def root(*args):
    return subprocess.run(
        ["/usr/bin/sudo", "-k", "-n", *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout


def invoke(binary, *args):
    return subprocess.run(
        [str(binary), *map(str, args)],
        input="",
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


@pytest.fixture
def isolated_pair(config):
    assert CLIENT == PREFIX / "bin/sudo-secretspec"
    assert CONFIG == PREFIX / "etc/sudo-secretspec.toml"
    vault = Path(config["vault"])
    assert vault == PREFIX / "sudo-secretspec"
    return vault, config["service_user"]


def replace_binary(path, source):
    if source is None:
        root("/bin/rm", str(path))
        return
    staged = path.with_name(path.name + ".version-pair-test")
    root("/usr/bin/install", "-m", "0755", str(source), str(staged))
    root("/bin/mv", "-f", str(staged), str(path))


def probe_stub(tmp_path, release):
    stub = tmp_path / "older-version"
    stub.write_text(
        "#!/bin/sh\n"
        'if [ "$#" -ne 1 ] || [ "$1" != "--version" ]; then exit 97; fi\n'
        f"printf '%s\\n' 'sudo-secretspec {release}'\n",
        encoding="utf-8",
    )
    return stub


def inflight_entries(vault):
    return sorted(
        root(
            "/usr/bin/find", str(vault / ".inflight"), "-mindepth", "1", "-print"
        ).splitlines()
    )


def assert_refused(result, client, broker):
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""
    assert f"client version {client}" in result.stderr
    assert f"broker version {broker}" in result.stderr


@pytest.mark.parametrize("peer", [OLD_VERSION, "invalid", None])
def test_current_client_refuses_other_broker_versions(
    tmp_path, isolated_pair, version, peer
):
    vault, _ = isolated_pair
    before = audit_tip(), inflight_entries(vault)
    backup = shutil.copy2(BROKER, tmp_path / "original-broker")
    marker = tmp_path / "run-started"
    replacement = probe_stub(tmp_path, peer) if peer is not None else None
    reported = OLD_VERSION if peer == OLD_VERSION else "unavailable"

    replace_binary(BROKER, replacement)
    try:
        for args in (
            ("set", "TEST_TOKEN", "--reason", REASON),
            ("audit-verify",),
            ("run", "--reason", REASON, "--", "/usr/bin/touch", str(marker)),
        ):
            assert_refused(run(*args), version, reported)
        doctor = run("doctor", "--json")
        assert doctor.returncode == 1, doctor.stderr
        report = json.loads(doctor.stdout)
        assert report["client_version"] == version
        assert report["broker_version"] == (
            OLD_VERSION if reported == OLD_VERSION else None
        )
        assert report["findings"][0]["code"] == "BOUNDARY_VERSION_MISMATCH"
    finally:
        replace_binary(BROKER, backup)

    assert not marker.exists()
    assert (audit_tip(), inflight_entries(vault)) == before


def test_current_broker_refuses_legacy_and_mismatched_client(
    tmp_path, isolated_pair, version
):
    vault, service_user = isolated_pair
    before = audit_tip(), inflight_entries(vault)
    backup = shutil.copy2(CLIENT, tmp_path / "original-client")
    replacement = probe_stub(tmp_path, OLD_VERSION)
    digest = hashlib.sha256(REASON.encode()).hexdigest()

    replace_binary(CLIENT, replacement)
    try:
        for frame, reported in (
            ([], "unavailable"),
            (["--client-version", OLD_VERSION], OLD_VERSION),
            (["--client-version", version], OLD_VERSION),
        ):
            result = invoke(
                "/usr/bin/sudo",
                "-k",
                "-n",
                "-u",
                service_user,
                BROKER,
                "__broker",
                "source-check",
                *frame,
                "--reason-sha256",
                digest,
            )
            assert_refused(result, reported, version)
        assert_refused(invoke(backup, "audit-verify"), OLD_VERSION, version)
    finally:
        replace_binary(CLIENT, backup)

    assert (audit_tip(), inflight_entries(vault)) == before
