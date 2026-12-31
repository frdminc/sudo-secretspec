#!/usr/bin/env python3
"""Synthetic APT install, update and upgrade from a locally signed repository.

Runs as root in a disposable container only (set APT_SMOKE_DISPOSABLE=1): it
replaces the APT lists and installs synthetic packages. ``--real-deb PATH``
also checks a built package and serves it through a locally signed index. Needs apt-utils, dpkg, gnupg, gpgv and python3.
Every key is generated here and discarded; nothing leaves 127.0.0.1.
"""

from __future__ import annotations

import functools
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aptrepo

PASSPHRASE = "synthetic smoke passphrase"
OLD = "0.21.1+sudo.9"
NEW = "0.21.1+sudo.10"


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        pass


DEFAULT_COMMAND_TIMEOUT = 300


def command(
    *argv: str, check: bool = True, timeout: float = DEFAULT_COMMAND_TIMEOUT
) -> subprocess.CompletedProcess:
    env = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
    result = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=timeout,
    )
    if check and result.returncode:
        raise SystemExit(f"{argv} failed:\n{result.stdout}{result.stderr}")
    return result


def make_key(directory: Path, name: str) -> tuple[str, bytes]:
    """An ephemeral signing key: (fingerprint, armored secret key).

    The passphrase protects nothing real, so it may appear in argv here.
    """
    directory.mkdir(mode=0o700)
    gpg = ["gpg", "--batch", "--no-tty", "--homedir", str(directory)]
    unlock = ["--pinentry-mode", "loopback", "--passphrase", PASSPHRASE]
    uid = f"{name} <{name}@invalid.example>"
    command(*gpg, *unlock, "--quick-generate-key", uid, "ed25519", "sign", "2y")
    listing = command(*gpg, "--with-colons", "--list-secret-keys").stdout
    fingerprint = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
    )
    secret = command(*gpg, *unlock, "--armor", "--export-secret-keys").stdout
    command("gpgconf", "--homedir", str(directory), "--kill", "all")
    return fingerprint, secret.encode()


def make_deb(directory: Path, version: str, arch: str) -> aptrepo.Package:
    stage = directory / f"stage-{version}-{arch}"
    elf = bytearray(64)
    elf[:6] = b"\x7fELF\x02\x01"
    elf[18:20] = aptrepo.ELF_MACHINES[arch].to_bytes(2, "little")
    for name in sorted(aptrepo.required_files(version)):
        path = stage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        binary = name in aptrepo.EXECUTABLES
        path.write_bytes(bytes(elf) if binary else f"{name} {version}\n".encode())
        path.chmod(0o755 if binary else 0o644)
    for name, target in aptrepo.required_links(version).items():
        (stage / name).parent.mkdir(parents=True, exist_ok=True)
        (stage / name).symlink_to(target)
    # Installed-Size in KiB: files and links rounded up, one per directory.
    kib = sum(
        1 if p.is_dir() and not p.is_symlink() else -(-p.lstat().st_size // 1024)
        for p in [stage, *stage.rglob("*")]
    )
    (stage / "DEBIAN").mkdir()
    (stage / "DEBIAN" / "control").write_text(
        f"Package: {aptrepo.PACKAGE}\nVersion: {version}\nSection: utils\n"
        f"Priority: optional\nArchitecture: {arch}\nInstalled-Size: {kib}\n"
        "Maintainer: Synthetic <synthetic@invalid.example>\n"
        "Description: synthetic test package\n Not for installation.\n"
    )
    for path in [stage, *stage.rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
    deb = directory / aptrepo.deb_name(version, arch)
    command("dpkg-deb", "--root-owner-group", "--build", str(stage), str(deb))
    aptrepo.inspect_deb(deb, version, arch)
    return aptrepo.Package(version, arch, deb, aptrepo.sha256(deb.read_bytes()))


def expect_refusal(label: str, function, *args) -> None:
    try:
        function(*args)
    except aptrepo.Refused as error:
        print(f"ok: {label}: {error}")
        return
    raise SystemExit(f"{label}: was not refused")


def versions_of(packages: list[aptrepo.Package]) -> dict[str, dict[str, str]]:
    versions: dict[str, dict[str, str]] = {}
    for package in packages:
        versions.setdefault(package.version, {})[package.arch] = package.digest
    return versions


class Apt:
    def __init__(self, url: str, keyring: Path) -> None:
        source = Path("/etc/apt/sources.list.d/sudo-secretspec.sources")
        source.write_text(
            f"Types: deb\nURIs: {url}\nSuites: stable\nComponents: main\n"
            f"Signed-By: {keyring}\n"
        )
        # Only the repository under test; the container's own sources stay put.
        self.options = [
            "-o",
            f"Dir::Etc::sourcelist={source}",
            "-o",
            "Dir::Etc::sourceparts=-",
            "-o",
            "APT::Update::Error-Mode=any",
            "-o",
            "Acquire::Retries=0",
        ]

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return command("apt-get", *self.options, *args, check=check)

    def forget(self) -> None:
        shutil.rmtree("/var/lib/apt/lists", ignore_errors=True)
        Path("/var/lib/apt/lists/partial").mkdir(parents=True)
        self.run("clean")

    def installed(self) -> str:
        argv = ["dpkg-query", "-W", "-f=${Version}", aptrepo.PACKAGE]
        return command(*argv).stdout

    def refuses(self, label: str, *expected: str, args=("update",)) -> None:
        """A fresh client must fail, and for the stated verification reason."""
        self.forget()
        if args[0] != "update":
            self.run("update")
        result = self.run(*args, check=False)
        output = result.stdout + result.stderr
        if not result.returncode or not any(text in output for text in expected):
            raise SystemExit(f"{label}: apt did not refuse as expected:\n{output}")
        print(f"ok: apt refuses {label}")


def check_real(deb: Path, apt_url: str, live: Path, fingerprint: str, key: bytes):
    """A real build passes inspection and APT fetches it from a signed index."""
    name, version, arch = deb.name.removesuffix(".deb").split("_")
    assert name == aptrepo.PACKAGE and deb.name == aptrepo.deb_name(version, arch)
    aptrepo.inspect_deb(deb, version, arch)
    digest = aptrepo.sha256(deb.read_bytes())
    site = live.parent.parent / "real"
    aptrepo.build_site([aptrepo.Package(version, arch, deb, digest)], site, 30)
    aptrepo.sign_site(site, fingerprint, key, PASSPHRASE)
    shutil.rmtree(live, ignore_errors=True)
    shutil.copytree(site, live)
    apt = Apt(apt_url, live / aptrepo.KEYRING)
    apt.forget()
    apt.run("update")
    apt.run("download", f"{aptrepo.PACKAGE}:{arch}={version}")
    (fetched,) = Path.cwd().glob("*.deb")
    assert aptrepo.sha256(fetched.read_bytes()) == digest
    # The upgrade test left a synthetic package installed. Exercise installation
    # from the signed real archive with a fresh dpkg state for this package.
    apt.run("remove", "-y", aptrepo.PACKAGE)
    apt.run(
        "install",
        "-y",
        "--no-install-recommends",
        f"{aptrepo.PACKAGE}:{arch}={version}",
    )
    assert apt.installed() == version
    # What the package declares is what dpkg records; earlier releases have none.
    declared = command("dpkg-deb", "--field", str(deb), "Installed-Size").stdout
    recorded = command(
        "dpkg-query", "-W", "-f=${Installed-Size}", aptrepo.PACKAGE
    ).stdout
    assert recorded.strip() == declared.strip()
    engine_version = version.replace("+sudo.", "-sudo.")
    assert (
        command("/usr/bin/secretspec", "--version").stdout.strip()
        == f"secretspec {engine_version}"
    )
    for name, target in aptrepo.required_links(version).items():
        assert os.readlink(f"/{name}") == target
        helper = Path(name).name
        # Found through PATH, as Git and Docker start it.
        assert (
            command(helper, "--version").stdout.strip() == f"{helper} {engine_version}"
        )
    broker = "/" + aptrepo.BROKER
    assert (
        command(broker, "--version").stdout.strip()
        == f"sudo-secretspec {engine_version}"
    )
    print(f"ok: real package {deb.name} ({digest}) installed from the signed archive")


def main() -> None:
    if os.geteuid() != 0 or os.environ.get("APT_SMOKE_DISPOSABLE") != "1":
        raise SystemExit("run only as root inside a disposable container")
    real = None
    if sys.argv[1:]:
        if len(sys.argv) != 3 or sys.argv[1] != "--real-deb":
            raise SystemExit("usage: smoke.py [--real-deb PATH]")
        real = Path(sys.argv[2]).resolve()
    arch = command("dpkg", "--print-architecture").stdout.strip()
    if arch not in aptrepo.ARCHES:
        raise SystemExit(f"unsupported test architecture: {arch}")

    with tempfile.TemporaryDirectory(prefix="apt-smoke-") as temporary:
        work = Path(temporary)
        work.chmod(0o755)
        os.chdir(work)  # apt-get download writes to the current directory
        fingerprint, key = make_key(work / "key", "archive")
        other_fingerprint, other_key = make_key(work / "other", "other")
        debs = work / "debs"
        debs.mkdir()
        old = [make_deb(debs, OLD, a) for a in aptrepo.ARCHES]
        new = [make_deb(debs, NEW, a) for a in aptrepo.ARCHES]

        served = work / "served"
        served.mkdir()
        handler = functools.partial(Quiet, directory=str(served))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        live = served / "repo"

        def fetch(path: str) -> bytes | None:
            target = live / path
            return target.read_bytes() if target.is_file() else None

        def publish(site: Path) -> None:
            shutil.rmtree(live, ignore_errors=True)
            shutil.copytree(site, live)

        assert aptrepo.read_published(fetch, {fingerprint}) is None
        expect_refusal(
            "first publication without bootstrap",
            aptrepo.check_forward,
            OLD,
            versions_of(old),
            None,
            False,
        )

        first = work / "first"
        aptrepo.build_site(old, first, 30)
        expect_refusal(
            "a key other than the configured fingerprint",
            aptrepo.sign_site,
            first,
            other_fingerprint,
            key,
            PASSPHRASE,
        )
        expect_refusal(
            "a wrong passphrase",
            aptrepo.sign_site,
            first,
            fingerprint,
            key,
            "wrong",
        )
        expect_refusal(
            "metadata outliving the key",
            lambda: _outlive(work, old, fingerprint, key),
        )
        aptrepo.sign_site(first, fingerprint, key, PASSPHRASE)
        publish(first)

        keyring = Path("/etc/apt/keyrings") / aptrepo.KEYRING
        keyring.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(live / aptrepo.KEYRING, keyring)
        keyring.chmod(0o644)
        apt = Apt(f"http://127.0.0.1:{server.server_port}/repo", keyring)
        apt.forget()
        apt.run("update")
        apt.run("install", "-y", "--no-install-recommends", aptrepo.PACKAGE)
        assert apt.installed() == OLD, apt.installed()
        print(f"ok: apt installed {OLD} through Signed-By")

        state = aptrepo.read_published(fetch, {fingerprint})
        assert state is not None and state.versions == versions_of(old)
        expect_refusal(
            "published state signed by an unexpected key",
            aptrepo.read_published,
            fetch,
            {other_fingerprint},
        )
        both = new + old
        aptrepo.check_forward(NEW, versions_of(both), state, False)
        second = work / "second"
        aptrepo.build_site(both, second, 30, state.indexes)
        aptrepo.sign_site(second, fingerprint, key, PASSPHRASE)
        # A client holding the previous InRelease can still fetch its indexes.
        for old_arch, digest in state.indexes:
            by_hash = f"dists/stable/main/binary-{old_arch}/by-hash/SHA256/{digest}"
            assert (second / by_hash).is_file(), by_hash
        publish(second)

        apt.run("update")
        apt.run("upgrade", "-y", "--no-install-recommends")
        assert apt.installed() == NEW, apt.installed()
        print(f"ok: apt upgraded to {NEW}")

        state = aptrepo.read_published(fetch, {fingerprint})
        assert state is not None
        expect_refusal(
            "rollback",
            aptrepo.check_forward,
            OLD,
            versions_of(old),
            state,
            False,
        )
        changed = versions_of(both)
        changed[NEW] = dict(changed[OLD])
        expect_refusal(
            "replacing a published version",
            aptrepo.check_forward,
            NEW,
            changed,
            state,
            False,
        )
        expect_refusal(
            "bootstrap over a published repository",
            aptrepo.check_forward,
            NEW,
            versions_of(both),
            state,
            True,
        )
        aptrepo.check_forward(NEW, versions_of(both), state, False)
        print("ok: republishing the same bytes is allowed")

        # Tampering: each case starts from the good signed tree.
        inrelease = live / "dists/stable/InRelease"
        text = inrelease.read_bytes()
        assert b"Label: sudo-secretspec" in text
        inrelease.write_bytes(
            text.replace(b"Label: sudo-secretspec", b"Label: altered")
        )
        apt.refuses("altered signed metadata", "BADSIG", "signature", "not signed")
        expect_refusal(
            "altered published state",
            aptrepo.read_published,
            fetch,
            {fingerprint},
        )

        publish(second)
        inrelease.unlink()
        release = live / "dists/stable/Release"
        release.write_bytes(release.read_bytes() + b"X-Altered: yes\n")
        apt.refuses(
            "altered detached-signed metadata", "BADSIG", "signature", "not signed"
        )

        publish(second)
        for index in (live / f"dists/stable/main/binary-{arch}").rglob("*"):
            if index.is_file():
                index.write_bytes(index.read_bytes() + b"\n")
        apt.refuses("an altered index", "Hash Sum mismatch", "unexpected size")

        publish(second)
        pooled = live / aptrepo.POOL / aptrepo.deb_name(NEW, arch)
        data = bytearray(pooled.read_bytes())
        data[-1] ^= 1
        pooled.write_bytes(bytes(data))
        apt.refuses(
            "an altered package",
            "Hash Sum mismatch",
            args=("download", f"{aptrepo.PACKAGE}={NEW}"),
        )

        third = work / "third"
        aptrepo.build_site(both, third, 30)
        aptrepo.sign_site(third, other_fingerprint, other_key, PASSPHRASE)
        publish(third)
        apt.refuses(
            "a repository signed by another key",
            "NO_PUBKEY",
            "Missing key",
            "not signed",
        )

        publish(second)
        apt.forget()
        apt.run("update")
        print("ok: the untouched repository verifies again")
        if real:
            url = f"http://127.0.0.1:{server.server_port}/repo"
            check_real(real, url, live, fingerprint, key)
        server.shutdown()
    print("APT repository smoke passed")


def _outlive(work: Path, packages, fingerprint: str, key: bytes) -> None:
    """Sign 366-day metadata with a key that expires sooner."""
    home = work / "short"
    home.mkdir(mode=0o700)
    gpg = ["gpg", "--batch", "--no-tty", "--homedir", str(home)]
    unlock = ["--pinentry-mode", "loopback", "--passphrase", PASSPHRASE]
    uid = "short <short@invalid.example>"
    command(*gpg, *unlock, "--quick-generate-key", uid, "ed25519", "sign", "30d")
    listing = command(*gpg, "--with-colons", "--list-secret-keys").stdout
    short = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
    )
    secret = command(*gpg, *unlock, "--armor", "--export-secret-keys").stdout
    command("gpgconf", "--homedir", str(home), "--kill", "all")
    site = work / "outlive"
    aptrepo.build_site(packages, site, 366)
    aptrepo.sign_site(site, short, secret.encode(), PASSPHRASE)


if __name__ == "__main__":
    main()
