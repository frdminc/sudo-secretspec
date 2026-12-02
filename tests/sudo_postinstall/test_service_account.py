"""The installed boundary runs as the service account the caller expects.

Opt-in: set `SUDO_SECRETSPEC_EXPECT_SERVICE_USER` and
`SUDO_SECRETSPEC_EXPECT_SERVICE_GROUP`. The sudo policy and the vault are read
with `sudo -n`, so run this only where that needs no password, such as a
throwaway CI runner.
"""

from __future__ import annotations

import grp
import os
import pwd
import re
import subprocess
from pathlib import Path

import pytest
from conftest import LINUX, POLICY_NAME

USER = os.environ.get("SUDO_SECRETSPEC_EXPECT_SERVICE_USER", "")
GROUP = os.environ.get("SUDO_SECRETSPEC_EXPECT_SERVICE_GROUP", "")

# Only a caller who named neither is not asking. Naming one is a failure below.
pytestmark = pytest.mark.skipif(
    not (USER or GROUP),
    reason="set SUDO_SECRETSPEC_EXPECT_SERVICE_USER and _GROUP",
)

NOLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"}


def _root(*argv: str) -> str:
    result = subprocess.run(
        ["sudo", "-n", *argv],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _highest_system_uid() -> int:
    if not LINUX:
        return 499
    text = Path("/etc/login.defs").read_text()
    for key, offset in (("SYS_UID_MAX", 0), ("UID_MIN", -1)):
        found = re.search(rf"^[ \t]*{key}[ \t]+(\d+)", text, re.MULTILINE)
        if found:
            return int(found.group(1)) + offset
    return 999


def test_the_config_names_the_expected_account(config):
    assert (config["service_user"], config["service_group"]) == (USER, GROUP)


def test_the_account_is_an_unprivileged_system_account():
    account = pwd.getpwnam(USER)
    group = grp.getgrnam(GROUP)

    assert account.pw_gid == group.gr_gid
    assert account.pw_uid not in (0, os.getuid())
    assert group.gr_gid not in (0, os.getgid())
    # `useradd --system` hands out the highest system uid first, so the limit
    # itself is a system uid.
    assert account.pw_uid <= _highest_system_uid()
    assert account.pw_shell in NOLOGIN_SHELLS


def test_the_vault_and_broker_state_belong_to_the_account(config):
    uid = pwd.getpwnam(USER).pw_uid
    gid = grp.getgrnam(GROUP).gr_gid
    vault = config["vault_realpath"]
    status = os.stat(vault)

    assert (status.st_uid, status.st_gid) == (uid, gid)
    assert _root("find", vault, "-type", "f").split(), "the vault holds no files"
    others = _root(
        "find", vault, "(", "!", "-user", USER, "-o", "!", "-group", GROUP, ")"
    )
    assert not others, f"not owned by {USER}:{GROUP}:\n{others}"


def test_the_sudo_policy_runs_the_broker_as_the_account():
    policy = _root("cat", f"/etc/sudoers.d/{POLICY_NAME}")
    rules = [line for line in policy.splitlines() if line and not line.startswith("#")]
    brokered = [line for line in rules if " __broker " in line]

    assert brokered
    for line in brokered:
        assert f" ALL=({USER}) " in line, line
    runas = set(re.findall(r"ALL=\(([^)]*)\)", "\n".join(rules)))
    assert runas <= {USER, "root"}
