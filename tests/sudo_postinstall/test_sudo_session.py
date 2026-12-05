"""A command that asks for a password leaves no cached sudo credential behind.

Opt-in: set `SUDO_SECRETSPEC_SESSION_TEST=1` and `SUDO_SECRETSPEC_CLIENT`. It
creates a temporary user with a password and a sudo rule, using `sudo -n`, so
run it only on a throwaway Linux machine such as a CI runner.
"""

from __future__ import annotations

import os
import pty
import re
import secrets
import select
import shlex
import signal
import subprocess
import time
from pathlib import Path

import pytest
from conftest import LINUX

CLIENT = os.environ.get("SUDO_SECRETSPEC_CLIENT", "")

pytestmark = pytest.mark.skipif(
    os.environ.get("SUDO_SECRETSPEC_SESSION_TEST") != "1",
    reason="set SUDO_SECRETSPEC_SESSION_TEST=1 on a throwaway machine",
)

USER = "ss-ci-session"
RULE = f"/etc/sudoers.d/zz-{USER}"
# The prompts of sudo ("[sudo] password for x: ") and sudo-rs
# ("[sudo: authenticate] Password: "), not the "a password is required" refusal.
PROMPT = re.compile(rb"\[sudo[^\]\n]*\][^\n]*[Pp]assword[^\n]*: ")


def _root(*argv: str, stdin: str | None = None) -> None:
    subprocess.run(
        ["sudo", "-n", *argv],
        input=stdin or "",
        text=True,
        timeout=60,
        check=True,
    )


@pytest.fixture
def password():
    """A user who may run anything through sudo, but only with this password."""
    value = secrets.token_urlsafe(24)
    # An empty home: a hosted runner keeps whole toolchains in /etc/skel, and
    # copying them outlasts the timeout.
    _root("useradd", "--no-create-home", "--shell", "/bin/bash", USER)
    try:
        home = f"/home/{USER}"
        _root("install", "-d", "-m", "0700", "-o", USER, "-g", USER, home)
        _root("chpasswd", stdin=f"{USER}:{value}\n")
        _root(
            "sh",
            "-c",
            f'umask 0227 && printf "%s\\n" "{USER} ALL=(ALL:ALL) ALL" > {RULE}',
        )
        yield value
    finally:
        _root("rm", "-f", RULE)
        _root("userdel", "--remove", "--force", USER)


def _in_terminal(script: str, password: str) -> tuple[str, int]:
    """Run `script` as the user on one terminal, answering each password prompt."""
    argv = ["sudo", "-n", "-u", USER, "-H", "/bin/bash", "-c", script]
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    output = b""
    answered = 0
    deadline = time.monotonic() + 180
    try:
        while True:
            assert time.monotonic() < deadline, output.decode(errors="replace")
            if not select.select([terminal], [], [], 1)[0]:
                continue
            try:
                chunk = os.read(terminal, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if len(PROMPT.findall(output)) > answered:
                answered += 1
                os.write(terminal, password.encode() + b"\n")
    except BaseException:
        os.kill(pid, signal.SIGKILL)
        raise
    finally:
        os.close(terminal)
        os.waitpid(pid, 0)
    return output.decode(errors="replace"), answered


@pytest.mark.skipif(not LINUX, reason="uses Linux account tools")
def test_the_client_leaves_no_credential_for_a_later_sudo(password, config, version):
    assert CLIENT, "set SUDO_SECRETSPEC_CLIENT"
    client = shlex.quote(CLIENT)
    uninstall = f"{client} uninstall --dry-run --non-interactive"
    # The broker that belongs to this client: <prefix>/libexec beside <prefix>/bin.
    broker = Path(CLIENT).parent.parent / "libexec" / "sudo-secretspec"
    verify = (
        f"-u {shlex.quote(config['service_user'])} "
        f"{shlex.quote(str(broker))} __broker audit-verify --client-version {shlex.quote(version)}"
    )
    steps = [
        ("authenticate", "sudo true"),
        # Control: this terminal does cache credentials.
        ("cached", "sudo -n true"),
        # The broker path ignores that cached credential.
        ("broker-cached", f"sudo -n {verify}"),
        ("broker-asked", f"sudo {verify}"),
        ("forget", "sudo -k"),
        ("forgotten", "sudo -n true"),
        ("client", uninstall),
        ("after-client", "sudo -n true"),
        # An authenticated broker verb. The name is absent, so nothing changes.
        ("destroy", f"{client} destroy SS_SESSION_ABSENT --reason 'session test'"),
        ("after-destroy", "sudo -n true"),
        ("forget-again", "sudo -k"),
        ("typed", f"sudo {uninstall}"),
        ("after-typed", "sudo -n true"),
        ("clean-up", "sudo -k"),
    ]
    script = "; ".join(f'{command}; echo "step {name} $?"' for name, command in steps)

    output, answered = _in_terminal(script, password)

    status = {
        name: int(code) for name, code in re.findall(r"step ([a-z-]+) (\d+)", output)
    }
    assert set(status) == {name for name, _ in steps}, output
    assert status["authenticate"] == 0, output
    assert status["cached"] == 0, output
    assert status["broker-cached"] != 0, output
    assert status["broker-asked"] == 0, output
    assert status["forgotten"] != 0, output
    assert status["client"] == 0, output
    assert status["after-client"] != 0, output
    assert status["after-destroy"] != 0, output
    # `sudo true`, the authenticated broker call, both client elevations and the
    # typed command.
    assert answered == 5, output

    # A hand-typed `sudo` is outside the client's control. The policy's
    # `timestamp_timeout=0` covers it on classic sudo only.
    sudo_version = subprocess.run(
        ["sudo", "--version"], capture_output=True, text=True, check=True
    ).stdout
    print(f"after a typed sudo, `sudo -n` exited {status['after-typed']}")
    if sudo_version.startswith("Sudo version "):
        assert status["after-typed"] != 0, output
