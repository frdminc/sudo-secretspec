#!/usr/bin/env python3
"""Build, sign and guard the sudo-secretspec APT repository (see ../APT.md).

``collect`` verifies published release assets and writes an unsigned repository,
``sign`` signs it with the dedicated archive key, and ``guard`` repeats the
rollback checks immediately before deployment. ``.github/workflows/apt-pages.yml``
runs them in separate jobs so that only ``sign`` ever sees the private key.
"""

from __future__ import annotations

import argparse
import email.utils
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import NoReturn, Self

PACKAGE = "sudo-secretspec"
ARCHES = ("amd64", "arm64")
SUITE = "stable"
COMPONENT = "main"
KEYRING = "sudo-secretspec-archive-keyring.pgp"
SIGNER_WORKFLOW = ".github/workflows/sudo-deb.yml"
POOL = f"pool/{COMPONENT}/s/{PACKAGE}"
INDEX_NAMES = ("Packages", "Packages.gz", "Packages.xz")

TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)-sudo\.([1-9]\d*)")
DEB_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)\+sudo\.([1-9]\d*)")
SHA256_RE = re.compile(r"[0-9a-f]{64}")

MAX_DEB = 200 * 1024 * 1024
MAX_METADATA = 4 * 1024 * 1024

# What a package of ours may carry. packaging/build-deb.sh produces it; a change
# there that adds a location or a maintainer script has to be reviewed here too.
ELF_MACHINES = {"amd64": 62, "arm64": 183}
ENGINE = "usr/bin/secretspec"
MEDIA = "usr/lib/sudo-secretspec/installer"
BROKER = f"{MEDIA}/libexec/sudo-secretspec"
SHARE = f"{MEDIA}/share/sudo-secretspec"
OBSERVER = f"{SHARE}/backup/sudo-secretspec-fsobserve"
EXECUTABLES = (ENGINE, BROKER, OBSERVER)
# The only links a package may carry, as {path: target}. See required_links().
HELPER_LINKS = {
    f"usr/bin/{name}": "secretspec"
    for name in ("docker-credential-secretspec", "git-credential-secretspec")
}
DOC = "usr/share/doc/sudo-secretspec"
REQUIRED_FILES = frozenset(
    {
        *EXECUTABLES,
        f"{SHARE}/AI-GUIDANCE.md",
        f"{SHARE}/sudo-secretspec-retired.toml",
        f"{SHARE}/skills/secretspec/SKILL.md",
        f"{SHARE}/skills/secretspec/references/broker.md",
        f"{SHARE}/skills/secretspec/references/collect.md",
        f"{SHARE}/skills/secretspec/scripts/secrets-collect.py",
        f"{SHARE}/skills/sudo-secretspec/SKILL.md",
        f"{SHARE}/skills/sudo-secretspec/scripts/secrets-collect.py",
        f"{SHARE}/backup/install.py",
        f"{SHARE}/backup/backup.py",
        f"{SHARE}/backup/observer.py",
        f"{SHARE}/backup/observer_linux.py",
        f"{SHARE}/backup/benchmark.py",
        f"{DOC}/copyright",
    }
)
OWNED_PREFIXES = ("usr/lib/sudo-secretspec/", f"{DOC}/")
PARENT_DIRS = frozenset(
    {
        "usr",
        "usr/bin",
        "usr/lib",
        "usr/lib/sudo-secretspec",
        "usr/share",
        "usr/share/doc",
        DOC,
    }
)
CONTROL_MEMBERS = frozenset({"control", "md5sums"})
CONTROL_FIELDS = frozenset(
    {
        "package",
        "version",
        "section",
        "priority",
        "architecture",
        "maintainer",
        "installed-size",
        "homepage",
        "depends",
        "recommends",
        "suggests",
        "description",
    }
)


class Refused(Exception):
    """A check failed; nothing may be published."""


def refuse(message: str) -> NoReturn:
    raise Refused(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- versions and release selection -----------------------------------------

VersionKey = tuple[int, ...]


def tag_key(tag: str) -> VersionKey:
    match = TAG_RE.fullmatch(tag)
    if not match:
        refuse(f"not a downstream release tag: {tag!r}")
    return tuple(int(part) for part in match.groups())


def deb_key(version: str) -> VersionKey:
    """Order of ``X.Y.Z+sudo.N`` versions; equals dpkg's order for this shape."""
    match = DEB_VERSION_RE.fullmatch(version)
    if not match:
        refuse(f"not a downstream package version: {version!r}")
    return tuple(int(part) for part in match.groups())


def required_files(version: str) -> frozenset[str]:
    if deb_key(version) <= (0, 21, 1, 10):
        return REQUIRED_FILES
    vendor = f"{SHARE}/skills/secretspec/scripts/_vendor/tomli"
    return REQUIRED_FILES.union(
        f"{vendor}/{name}"
        for name in ("LICENSE", "__init__.py", "_parser.py", "_re.py", "_types.py")
    )


def required_links(version: str) -> Mapping[str, str]:
    """Releases after 0.21.1-sudo.11 link the credential helpers to the engine."""
    return HELPER_LINKS if deb_key(version) > (0, 21, 1, 11) else {}


def requires_installed_size(version: str) -> bool:
    """Releases after 0.21.1-sudo.11 declare their installed size."""
    return deb_key(version) > (0, 21, 1, 11)


def installed_size(members: Mapping[str, tuple[tarfile.TarInfo, bytes]]) -> int:
    """Debian's Installed-Size estimate in KiB, as in deb-substvars(5).

    Each file and symbolic link is rounded up to whole KiB, and every other
    member counts as one. Packages with hard links are refused elsewhere.
    """
    total = 0
    for info, body in members.values():
        if info.isreg():
            total += (len(body) + 1023) // 1024
        elif info.issym():
            total += (len(info.linkname.encode()) + 1023) // 1024
        else:
            total += 1
    return total


def deb_version(tag: str) -> str:
    major, minor, patch, serial = tag_key(tag)
    return f"{major}.{minor}.{patch}+sudo.{serial}"


def deb_name(version: str, arch: str) -> str:
    return f"{PACKAGE}_{version}_{arch}.deb"


def expected_assets(tag: str) -> list[str]:
    names = [deb_name(deb_version(tag), arch) for arch in ARCHES]
    return sorted(names + [f"{name}.sha256" for name in names])


def select_releases(releases: Iterable[Mapping], tag: str, retain: int) -> list[str]:
    """Return the tags to index, newest first; ``tag`` must be the newest.

    Eligible releases are published, not prereleases, and carry a ``.deb``.
    """
    tag_key(tag)
    if retain < 1:
        refuse("at least one version must be retained")
    eligible: dict[str, list[str]] = {}
    for release in releases:
        name = release.get("tag_name") or ""
        assets = [asset["name"] for asset in release.get("assets", [])]
        if release.get("draft") or release.get("prerelease"):
            continue
        if not TAG_RE.fullmatch(name):
            continue
        if not any(asset.endswith(".deb") for asset in assets):
            continue
        if name in eligible:
            refuse(f"two releases claim the tag {name}")
        eligible[name] = assets
    if tag not in eligible:
        refuse(f"{tag} is not a published, non-prerelease release with .deb assets")
    ordered = sorted(eligible, key=tag_key, reverse=True)
    if ordered[0] != tag:
        refuse(
            f"refusing rollback: {ordered[0]} is newer than {tag}; only the newest "
            "release with .deb assets can be published"
        )
    chosen = ordered[:retain]
    for name in chosen:
        found = sorted(
            asset for asset in eligible[name] if asset.endswith((".deb", ".deb.sha256"))
        )
        if found != expected_assets(name):
            refuse(f"{name} must carry exactly {expected_assets(name)}, found {found}")
    return chosen


# --- artifact verification ---------------------------------------------------


def verify_checksum(deb: Path, checksum: Path) -> str:
    text = checksum.read_text(encoding="ascii", errors="replace")
    match = re.fullmatch(r"([0-9a-f]{64})  ([^\n]+)\n?", text)
    if not match or match.group(2) != deb.name:
        refuse(f"{checksum.name} is not a single sha256 record for {deb.name}")
    if deb.stat().st_size > MAX_DEB:
        refuse(f"{deb.name} is larger than {MAX_DEB} bytes")
    actual = sha256(deb.read_bytes())
    if actual != match.group(1):
        refuse(f"checksum mismatch for {deb.name}")
    return actual


def parse_stanza(text: str) -> dict[str, str]:
    """One deb822 paragraph, keys lower-cased; duplicates are refused."""
    fields: dict[str, str] = {}
    last = None
    for line in text.rstrip("\n").split("\n"):
        if line.startswith((" ", "\t")) and last:
            fields[last] += "\n" + line
            continue
        key, separator, value = line.partition(":")
        if not separator or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", key):
            refuse(f"malformed control line: {line!r}")
        last = key.lower()
        if last in fields:
            refuse(f"duplicate control field: {key}")
        fields[last] = value.strip()
    return fields


def package_tar(deb: Path, option: str) -> dict[str, tuple[tarfile.TarInfo, bytes]]:
    """One of a package's tars, unpacked by dpkg-deb and read without extraction."""
    data = run(["dpkg-deb", option, str(deb)]).stdout
    members: dict[str, tuple[tarfile.TarInfo, bytes]] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for info in archive:
            path = info.name.removeprefix("./").rstrip("/")
            path = "" if path == "." else path
            if path.startswith("/") or ".." in path.split("/") or path in members:
                refuse(f"unsafe or repeated member: {info.name!r}")
            body = archive.extractfile(info).read() if info.isreg() else b""
            members[path] = (info, body)
    return members


def inspect_deb(deb: Path, version: str, arch: str) -> None:
    """Refuse a package whose control data or payload is not what we ship."""
    control = package_tar(deb, "--ctrl-tarfile")
    for path, (info, _) in control.items():
        if path and (path not in CONTROL_MEMBERS or not info.isreg()):
            refuse(f"maintainer scripts and extra control files are refused: {path}")
    fields = parse_stanza(run(["dpkg-deb", "--field", str(deb)], text=True).stdout)
    unknown = sorted(set(fields) - CONTROL_FIELDS)
    if unknown:
        refuse(f"unexpected control fields: {unknown}")
    for key, want in (
        ("package", PACKAGE),
        ("version", version),
        ("architecture", arch),
    ):
        if fields.get(key) != want:
            refuse(f"control {key} is {fields.get(key)!r}, expected {want!r}")
    if fields.get("priority", "optional") != "optional":
        refuse("package priority must be optional")

    files = {}
    links = required_links(version)
    linked = set()
    payload = package_tar(deb, "--fsys-tarfile")
    for path, (info, body) in payload.items():
        helper = info.issym() and info.linkname == links.get(path)
        if not (info.isreg() or info.isdir() or helper):
            refuse(f"links and special files are not allowed: {path}")
        if info.uid or info.gid:
            refuse(f"member is not owned by root: {path}")
        if helper:
            # A symbolic link's own mode is always 0777 and grants nothing.
            linked.add(path)
            continue
        if info.mode & 0o7022:
            refuse(f"unsafe mode {info.mode:o} on /{path}")
        owned = path.startswith(OWNED_PREFIXES)
        if info.isdir():
            if path and path not in PARENT_DIRS and not owned:
                refuse(f"package creates a directory outside its paths: {path}")
            continue
        if path != ENGINE and not owned:
            refuse(f"package installs a file outside its paths: {path}")
        files[path] = (info.mode, body)
    missing = sorted(required_files(version) - set(files))
    if missing:
        refuse(f"package is missing files: {missing}")
    unlinked = sorted(set(links) - linked)
    if unlinked:
        refuse(f"package is missing helper links: {unlinked}")
    if requires_installed_size(version):
        size = str(installed_size(payload))
        declared = fields.get("installed-size")
        if declared != size:
            refuse(f"control installed-size is {declared!r}, expected {size!r}")
    for path in EXECUTABLES:
        mode, body = files[path]
        if not mode & 0o100:
            refuse(f"{path} is not executable")
        if (
            len(body) < 20
            or body[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(body[18:20], "little") != ELF_MACHINES[arch]
        ):
            refuse(f"{path} is not a {arch} ELF executable")
    if b"sudo-secretspec-test" in files[BROKER][1]:
        refuse("broker contains the test-boundary layout")


DEFAULT_SUBPROCESS_TIMEOUT = 300


def run(
    argv: list[str], *, timeout: float = DEFAULT_SUBPROCESS_TIMEOUT, **kwargs
) -> subprocess.CompletedProcess:
    result = subprocess.run(
        argv, check=False, capture_output=True, timeout=timeout, **kwargs
    )
    if result.returncode:
        stderr = result.stderr
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        refuse(f"{' '.join(argv[:3])} failed ({result.returncode}): {stderr.strip()}")
    return result


def tag_commit(tag: str, trusted_ref: str) -> str:
    """The tag's commit, which must already be on the trusted branch."""
    argv = ["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"]
    commit = run(argv, text=True).stdout.strip()
    run(["git", "merge-base", "--is-ancestor", commit, trusted_ref], text=True)
    return commit


def attestation_argv(path: Path, repo: str, tag: str, commit: str) -> list[str]:
    ref = f"refs/tags/{tag}"
    return [
        "gh",
        "attestation",
        "verify",
        str(path),
        "--repo",
        repo,
        "--cert-identity",
        f"https://github.com/{repo}/{SIGNER_WORKFLOW}@{ref}",
        "--source-ref",
        ref,
        "--source-digest",
        commit,
        "--deny-self-hosted-runners",
    ]


def list_releases(repo: str) -> list[dict]:
    argv = ["gh", "api", "--paginate", f"repos/{repo}/releases?per_page=100"]
    output = run(argv + ["--jq", ".[] | @json"], text=True).stdout
    return [json.loads(line) for line in output.splitlines() if line]


@dataclass(frozen=True)
class Package:
    version: str
    arch: str
    path: Path
    digest: str


def fetch_packages(repo: str, tag: str, trusted_ref: str, work: Path) -> list[Package]:
    """Download one release's packages and verify checksum, origin and content."""
    commit = tag_commit(tag, trusted_ref)
    directory = work / tag
    directory.mkdir()
    for name in expected_assets(tag):
        argv = ["gh", "release", "download", tag, "--repo", repo]
        run(argv + ["--pattern", name, "--dir", str(directory)], text=True)
    landed = sorted(path.name for path in directory.iterdir())
    if landed != expected_assets(tag):
        refuse(f"download of {tag} produced {landed}")
    version = deb_version(tag)
    packages = []
    for arch in ARCHES:
        deb = directory / deb_name(version, arch)
        digest = verify_checksum(deb, directory / f"{deb.name}.sha256")
        run(attestation_argv(deb, repo, tag, commit), text=True)
        inspect_deb(deb, version, arch)
        packages.append(Package(version, arch, deb, digest))
    return packages


# --- OpenPGP -----------------------------------------------------------------


def normalize_fingerprint(value: str) -> str:
    fingerprint = value.replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", fingerprint):
        refuse("the signing fingerprint must be a full 40 or 64 digit fingerprint")
    return fingerprint


class GnuPG:
    """A throwaway GnuPG home that is removed, with its agent, on exit."""

    def __enter__(self) -> Self:
        self.home = Path(tempfile.mkdtemp(prefix="apt-gpg-"))
        return self

    def __exit__(self, *_exc) -> None:
        try:
            subprocess.run(
                ["gpgconf", "--homedir", str(self.home), "--kill", "all"],
                capture_output=True,
                check=False,
                timeout=30,
            )
        finally:
            shutil.rmtree(self.home, ignore_errors=True)

    def argv(self, *args: str) -> list[str]:
        return ["gpg", "--batch", "--no-tty", "--homedir", str(self.home), *args]

    def run(self, *args: str, stdin: bytes | None = None) -> bytes:
        env = {k: v for k, v in os.environ.items() if not k.startswith("APT_SIGNING_")}
        return run(self.argv(*args), input=stdin, env=env).stdout


def require_signer(status: str, fingerprints: set[str]) -> list[str]:
    """Check ``--status-fd`` output: one good signature by an allowed key."""
    lines = [
        line.split()[1:] for line in status.splitlines() if line.startswith("[GNUPG:] ")
    ]
    bad = {"BADSIG", "ERRSIG", "REVKEYSIG", "NODATA"}
    if any(line and line[0] in bad for line in lines):
        refuse("signature verification failed")
    valid = [line for line in lines if line and line[0] == "VALIDSIG"]
    # VALIDSIG ends with the primary key's fingerprint, also for subkeys.
    if len(valid) != 1 or valid[0][-1] not in fingerprints:
        refuse("not signed by exactly the expected archive key")
    return valid[0][1:]


def gpgv(keyring: Path, *args: str) -> tuple[int, str]:
    """Run gpgv against only ``keyring``; return its exit code and status lines."""
    argv = ["gpgv", "--keyring", str(keyring), "--status-fd", "1", *args]
    result = subprocess.run(argv, check=False, capture_output=True, timeout=60)
    return result.returncode, result.stdout.decode("utf-8", errors="replace")


def verify_inrelease(inrelease: bytes, keyring: bytes, fingerprints: set[str]) -> bytes:
    """Return the signed text of a published ``InRelease`` after checking it."""
    with tempfile.TemporaryDirectory(prefix="apt-verify-") as temporary:
        work = Path(temporary)
        (work / "keyring.pgp").write_bytes(keyring)
        (work / "InRelease").write_bytes(inrelease)
        text = work / "Release"
        # The status lines decide: an expired key must not block the next
        # publication, which is how it gets replaced.
        _, status = gpgv(
            work / "keyring.pgp", "--output", str(text), str(work / "InRelease")
        )
        require_signer(status, fingerprints)
        return text.read_bytes()


# --- published state and rollback protection ---------------------------------


def parse_release_file(text: str) -> dict[str, tuple[str, int]]:
    """``path -> (sha256, size)`` from a Release file."""
    table = {}
    inside = False
    for line in text.splitlines():
        if not line.startswith(" "):
            inside = line.strip() == "SHA256:"
            continue
        if inside:
            parts = line.split()
            if len(parts) != 3 or not SHA256_RE.fullmatch(parts[0]):
                refuse("malformed SHA256 entry in Release")
            table[parts[2]] = (parts[0], int(parts[1]))
    return table


def parse_packages(text: str) -> dict[str, dict[str, str]]:
    """``version -> arch -> sha256`` for our package in a Packages index."""
    versions: dict[str, dict[str, str]] = {}
    for paragraph in re.split(r"\n\s*\n", text.strip()):
        if not paragraph:
            continue
        fields = parse_stanza(paragraph)
        if fields.get("package") != PACKAGE:
            refuse(f"unexpected package in index: {fields.get('package')!r}")
        version = fields.get("version", "")
        deb_key(version)
        arch = fields.get("architecture", "")
        arches = versions.setdefault(version, {})
        if arch not in ARCHES or arch in arches:
            refuse(f"unexpected or repeated architecture for {version}: {arch!r}")
        arches[arch] = fields.get("sha256", "")
    return versions


@dataclass
class Published:
    versions: dict[str, dict[str, str]]
    # (arch, digest) -> bytes: the live index files, kept for by-hash clients.
    indexes: dict[tuple[str, str], bytes] = field(default_factory=dict)


Fetch = Callable[[str], "bytes | None"]


def http_fetch(base_url: str) -> Fetch:
    if urllib.parse.urlsplit(base_url).scheme != "https":
        refuse("the repository URL must use https")

    def fetch(path: str) -> bytes | None:
        # A fresh query string asks the CDN for the current object.
        url = f"{base_url.rstrip('/')}/{path}?nonce={secrets.token_hex(8)}"
        request = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                if urllib.parse.urlsplit(response.url).scheme != "https":
                    refuse("repository redirected away from https")
                data = response.read(MAX_METADATA + 1)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            refuse(f"cannot read published state: HTTP {error.code} for {path}")
        except OSError as error:
            refuse(f"cannot read published state: {error}")
        if len(data) > MAX_METADATA:
            refuse(f"published {path} is unexpectedly large")
        return data

    return fetch


def read_published(fetch: Fetch, fingerprints: set[str]) -> Published | None:
    """The live repository's authenticated state; None only if there is none."""
    inrelease = fetch(f"dists/{SUITE}/InRelease")
    if inrelease is None:
        return None
    keyring = fetch(KEYRING)
    if keyring is None:
        refuse("published repository has no keyring")
    text = verify_inrelease(inrelease, keyring, fingerprints)
    table = parse_release_file(text.decode("utf-8", errors="replace"))
    published = Published({})
    for arch in ARCHES:
        directory = f"{COMPONENT}/binary-{arch}"
        for name in INDEX_NAMES:
            if f"{directory}/{name}" not in table:
                refuse(f"published Release does not list {directory}/{name}")
            digest, size = table[f"{directory}/{name}"]
            data = fetch(f"dists/{SUITE}/{directory}/by-hash/SHA256/{digest}")
            if data is None or len(data) != size or sha256(data) != digest:
                refuse(f"published {directory}/{name} does not match its Release")
            published.indexes[arch, digest] = data
            if name == "Packages":
                for version, arches in parse_packages(data.decode("utf-8")).items():
                    published.versions.setdefault(version, {}).update(arches)
    if not published.versions:
        refuse("published repository lists no versions")
    return published


def check_forward(
    candidate: str,
    versions: Mapping[str, Mapping[str, str]],
    published: Published | None,
    bootstrap: bool,
) -> None:
    """Refuse rollback, replacement of a published version, or a missing state."""
    if published is None:
        if not bootstrap:
            refuse(
                "no published repository found; only the very first publication "
                "may run with bootstrap enabled"
            )
        return
    if bootstrap:
        refuse("bootstrap is enabled but a repository is already published")
    newest = max(published.versions, key=deb_key)
    if deb_key(candidate) < deb_key(newest):
        refuse(f"refusing rollback: published {newest} is newer than {candidate}")
    for version in set(versions) & set(published.versions):
        if dict(versions[version]) != published.versions[version]:
            refuse(f"published packages of {version} may not change; cut a new serial")


# --- repository generation ---------------------------------------------------


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def build_site(
    packages: list[Package],
    site: Path,
    valid_days: int,
    previous: Mapping[tuple[str, str], bytes] | None = None,
) -> None:
    """Write an unsigned repository for already verified ``packages``."""
    if not 1 <= valid_days <= 366:
        refuse("metadata validity must be between 1 and 366 days")
    if site.exists() and any(site.iterdir()):
        refuse(f"output directory is not empty: {site}")
    for package in packages:
        write(site / POOL / package.path.name, package.path.read_bytes())

    dist = site / "dists" / SUITE
    # SHA256 only; apt also names by-hash requests after the strongest hash.
    no_weak = [
        argument
        for index in ("Packages", "Release")
        for algorithm in ("MD5", "SHA1", "SHA512")
        for argument in ("-o", f"APT::FTPArchive::{index}::{algorithm}=false")
    ]
    for arch in ARCHES:
        argv = ["apt-ftparchive", *no_weak, "--arch", arch, "packages", "pool"]
        index = run(argv, cwd=site).stdout
        listed = parse_packages(index.decode("utf-8"))
        wanted = {p.version: {arch: p.digest} for p in packages if p.arch == arch}
        if listed != wanted:
            refuse(f"generated {arch} index does not match the verified packages")
        directory = dist / COMPONENT / f"binary-{arch}"
        variants = {
            "Packages": index,
            "Packages.gz": gzip.compress(index, mtime=0),
            "Packages.xz": lzma.compress(index),
        }
        for name, data in variants.items():
            write(directory / name, data)
            write(directory / "by-hash" / "SHA256" / sha256(data), data)
        for (old_arch, digest), data in (previous or {}).items():
            if old_arch == arch:
                write(directory / "by-hash" / "SHA256" / digest, data)

    settings = {
        "Origin": "frdminc",
        "Label": PACKAGE,
        "Suite": SUITE,
        "Codename": SUITE,
        "Architectures": " ".join(ARCHES),
        "Components": COMPONENT,
        "Description": "sudo-secretspec downstream packages",
        "Acquire-By-Hash": "yes",
        # Seconds; apt-ftparchive derives Valid-Until from it (it ignores a
        # literal Release::Valid-Until setting).
        "ValidTime": str(valid_days * 86400),
    }
    options = [
        argument
        for key, value in settings.items()
        for argument in ("-o", f"APT::FTPArchive::Release::{key}={value}")
    ]
    argv = ["apt-ftparchive", *no_weak, *options, "release", f"dists/{SUITE}"]
    write(dist / "Release", run(argv, cwd=site).stdout)
    validate_site(site)


def validate_site(site: Path) -> dict[str, dict[str, str]]:
    """Check an unsigned or signed tree is self-consistent; return its versions."""
    dist = site / "dists" / SUITE
    allowed_top = {"dists", "pool", KEYRING}
    if {path.name for path in site.iterdir()} - allowed_top:
        refuse("unexpected files at the repository root")
    if any(path.is_symlink() for path in site.rglob("*")):
        refuse("the repository may not contain symlinks")
    release = (dist / "Release").read_text(encoding="utf-8")
    table = parse_release_file(release)
    wanted = {
        f"{COMPONENT}/binary-{arch}/{name}" for arch in ARCHES for name in INDEX_NAMES
    }
    if set(table) != wanted:
        refuse(f"Release lists unexpected files: {sorted(table)}")
    for field_name in ("Valid-Until:", "Acquire-By-Hash: yes"):
        if field_name not in release:
            refuse(f"Release lacks {field_name}")
    for path, (digest, size) in table.items():
        data = (dist / path).read_bytes()
        if len(data) != size or sha256(data) != digest:
            refuse(f"{path} does not match Release")
    versions: dict[str, dict[str, str]] = {}
    pooled = set()
    for arch in ARCHES:
        text = (dist / COMPONENT / f"binary-{arch}" / "Packages").read_text("utf-8")
        for version, arches in parse_packages(text).items():
            name = deb_name(version, arch)
            deb = site / POOL / name
            if set(arches) != {arch} or sha256(deb.read_bytes()) != arches[arch]:
                refuse(f"{name} does not match its index entry")
            if f"Filename: {POOL}/{name}\n" not in text:
                refuse(f"{name} is not indexed at its pool path")
            versions.setdefault(version, {}).update(arches)
            pooled.add(name)
    present = {path.name for path in (site / "pool").rglob("*") if path.is_file()}
    if present != pooled:
        refuse("the pool and the indexes disagree")
    return versions


# --- signing -----------------------------------------------------------------


def release_expiry(release: str) -> float:
    match = re.search(r"^Valid-Until: (.+)$", release, re.MULTILINE)
    if not match:
        refuse("Release lacks Valid-Until")
    return email.utils.parsedate_to_datetime(match.group(1)).timestamp()


def sign_site(site: Path, fingerprint: str, key: bytes, passphrase: str) -> None:
    """Sign ``Release`` and publish the public key; the private key stays in RAM/tmp.

    The key arrives on gpg's stdin and the passphrase on a pipe, never as an
    argument. Both signatures are then re-verified with the public key alone.
    """
    fingerprint = normalize_fingerprint(fingerprint)
    validate_site(site)
    dist = site / "dists" / SUITE
    release = dist / "Release"
    until = release_expiry(release.read_text("utf-8"))
    if not key.strip():
        refuse("APT_SIGNING_KEY is empty")
    secret = (passphrase + "\n").encode()
    with GnuPG() as gpg:
        gpg.run("--import", stdin=key)
        listing = gpg.run("--with-colons", "--fingerprint", "--list-secret-keys")
        records = [line.split(":") for line in listing.decode().splitlines()]
        primary = [
            records[i + 1][9]
            for i, record in enumerate(records[:-1])
            if record[0] == "sec" and records[i + 1][0] == "fpr"
        ]
        if primary != [fingerprint]:
            refuse("the secret key does not match APT_SIGNING_FINGERPRINT")
        common = (
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--local-user",
            fingerprint,
            "--digest-algo",
            "SHA512",
        )
        inrelease = dist / "InRelease"
        detached = dist / "Release.gpg"
        for target, mode in (
            (inrelease, ["--clearsign"]),
            (detached, ["--armor", "--detach-sign"]),
        ):
            target.unlink(missing_ok=True)
            gpg.run(*common, "--output", str(target), *mode, str(release), stdin=secret)
        public = gpg.run("--export-options", "export-minimal", "--export", fingerprint)
        listing = gpg.run("--with-colons", "--fingerprint", "--list-keys").decode()
    keyring = site / KEYRING
    keyring.write_bytes(public)

    with tempfile.TemporaryDirectory(prefix="apt-verify-") as temporary:
        text = Path(temporary) / "Release"
        for arguments in (
            ["--output", str(text), str(inrelease)],
            [str(detached), str(release)],
        ):
            code, status = gpgv(keyring.resolve(), *arguments)
            signature = require_signer(status, {fingerprint})
            if code or "EXPSIG" in status or "EXPKEYSIG" in status:
                refuse("a new signature does not verify, or its key has expired")
        if text.read_bytes().rstrip(b"\n") != release.read_bytes().rstrip(b"\n"):
            refuse("InRelease does not carry the Release text")
    # Neither the primary nor the signing subkey may lapse before the metadata
    # does, or clients start failing before Valid-Until.
    kind = expiry = ""
    for record in (line.split(":") for line in listing.splitlines()):
        if record[0] in ("pub", "sub"):
            kind, expiry = record[0], record[6]
        elif (
            record[0] == "fpr"
            and (kind == "pub" or record[9] == signature[0])
            and expiry
            and float(expiry) < until
        ):
            refuse("the signing key expires before the metadata does")


# --- command line ------------------------------------------------------------


def published_state(args: argparse.Namespace) -> Published | None:
    fingerprints = {normalize_fingerprint(args.fingerprint)}
    if args.previous_fingerprint:
        fingerprints.add(normalize_fingerprint(args.previous_fingerprint))
    return read_published(http_fetch(args.base_url), fingerprints)


def collect(args: argparse.Namespace) -> None:
    chosen = select_releases(list_releases(args.repo), args.tag, args.retain)
    published = published_state(args)
    with tempfile.TemporaryDirectory(prefix="apt-collect-") as work:
        packages = [
            package
            for tag in chosen
            for package in fetch_packages(args.repo, tag, args.trusted_ref, Path(work))
        ]
        versions: dict[str, dict[str, str]] = {}
        for package in packages:
            versions.setdefault(package.version, {})[package.arch] = package.digest
        candidate = deb_version(args.tag)
        check_forward(candidate, versions, published, args.bootstrap)
        previous = published.indexes if published else None
        build_site(packages, args.site, args.valid_days, previous)
    state = {"tag": args.tag, "candidate": candidate, "versions": versions}
    write(args.state, (json.dumps(state, indent=2, sort_keys=True) + "\n").encode())
    print(f"verified {', '.join(chosen)}; unsigned repository in {args.site}")


def sign(args: argparse.Namespace) -> None:
    key = os.environ.pop("APT_SIGNING_KEY", "").encode()
    passphrase = os.environ.pop("APT_SIGNING_PASSPHRASE", "")
    sign_site(args.site, args.fingerprint, key, passphrase)
    print(f"signed {args.site} with {normalize_fingerprint(args.fingerprint)}")


def guard(args: argparse.Namespace) -> None:
    state = json.loads(args.state.read_text("utf-8"))
    if state["tag"] != args.tag or state["candidate"] != deb_version(args.tag):
        refuse("the collected state is for a different release")
    select_releases(list_releases(args.repo), args.tag, 1)
    check_forward(
        state["candidate"], state["versions"], published_state(args), args.bootstrap
    )
    print(f"{args.tag} is still safe to deploy")


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = top.add_subparsers(required=True)
    for name, function in (("collect", collect), ("sign", sign), ("guard", guard)):
        command = commands.add_parser(name, help=function.__name__)
        command.set_defaults(function=function)
        command.add_argument("--fingerprint", required=True)
        if name != "sign":
            command.add_argument("--repo", required=True)
            command.add_argument("--tag", required=True)
            command.add_argument("--base-url", required=True)
            command.add_argument("--previous-fingerprint", default="")
            command.add_argument("--bootstrap", action="store_true")
            command.add_argument("--state", type=Path, required=True)
        if name != "guard":
            command.add_argument("--site", type=Path, required=True)
        if name == "collect":
            command.add_argument("--trusted-ref", required=True)
            command.add_argument("--retain", type=int, default=2)
            command.add_argument("--valid-days", type=int, default=180)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        args.function(args)
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
