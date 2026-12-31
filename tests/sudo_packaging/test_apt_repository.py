"""Tests for packaging/apt-repository; package tests need dpkg-deb.

The signing and APT client behaviour is covered by
packaging/apt-repository/smoke.py, which needs a disposable Debian container.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packaging" / "apt-repository"))

import aptrepo

WORKFLOW = ROOT / ".github" / "workflows" / "apt-pages.yml"
NEW = "v0.21.1-sudo.10"
OLD = "v0.21.1-sudo.9"
VERSION = "0.21.1+sudo.10"
DIGEST = "a" * 64


def release(tag: str, assets=None, **flags) -> dict:
    names = aptrepo.expected_assets(tag) if assets is None else assets
    return {"tag_name": tag, "assets": [{"name": name} for name in names], **flags}


# --- release selection -------------------------------------------------------


def test_expected_asset_names_match_the_deb_workflow():
    assert aptrepo.expected_assets(NEW) == [
        "sudo-secretspec_0.21.1+sudo.10_amd64.deb",
        "sudo-secretspec_0.21.1+sudo.10_amd64.deb.sha256",
        "sudo-secretspec_0.21.1+sudo.10_arm64.deb",
        "sudo-secretspec_0.21.1+sudo.10_arm64.deb.sha256",
    ]


def test_selects_newest_numerically_and_retains():
    releases = [release(OLD), release(NEW), release("v0.21.1-sudo.8")]
    assert aptrepo.select_releases(releases, NEW, 2) == [NEW, OLD]
    releases.append(release("v0.22.0-sudo.1"))
    with pytest.raises(aptrepo.Refused, match="rollback"):
        aptrepo.select_releases(releases, NEW, 2)


def test_older_release_is_a_rollback():
    with pytest.raises(aptrepo.Refused, match="rollback"):
        aptrepo.select_releases([release(OLD), release(NEW)], OLD, 1)


@pytest.mark.parametrize("flag", ["draft", "prerelease"])
def test_unpublished_releases_are_ignored_and_not_publishable(flag):
    releases = [release(OLD), release(NEW, **{flag: True})]
    assert aptrepo.select_releases(releases, OLD, 2) == [OLD]
    with pytest.raises(aptrepo.Refused, match="not a published"):
        aptrepo.select_releases(releases, NEW, 2)


def test_releases_without_debs_are_skipped():
    releases = [release(NEW), release(OLD, assets=["x.tar.gz"])]
    assert aptrepo.select_releases(releases, NEW, 2) == [NEW]


@pytest.mark.parametrize(
    "assets",
    [
        aptrepo.expected_assets(NEW)[:-1],
        [*aptrepo.expected_assets(NEW), "other_1_amd64.deb"],
    ],
)
def test_incomplete_or_extra_assets_are_refused(assets):
    with pytest.raises(aptrepo.Refused, match="exactly"):
        aptrepo.select_releases([release(NEW, assets=assets)], NEW, 1)


@pytest.mark.parametrize(
    "tag",
    ["v0.21.1-sudo.0", "v0.21.1", "v0.21.1-sudo.10\n", "refs/tags/v0.21.1-sudo.1"],
)
def test_tag_grammar(tag):
    with pytest.raises(aptrepo.Refused):
        aptrepo.tag_key(tag)


# --- checksums and provenance ------------------------------------------------


def test_checksum_record(tmp_path):
    deb = tmp_path / aptrepo.deb_name(VERSION, "amd64")
    deb.write_bytes(b"package")
    checksum = tmp_path / f"{deb.name}.sha256"
    digest = aptrepo.sha256(b"package")
    checksum.write_text(f"{digest}  {deb.name}\n")
    assert aptrepo.verify_checksum(deb, checksum) == digest
    for text, message in [
        (f"{digest}  other.deb\n", "single sha256 record"),
        (f"{digest}  {deb.name}\n{digest}  {deb.name}\n", "single sha256 record"),
        (f"{DIGEST}  {deb.name}\n", "mismatch"),
    ]:
        checksum.write_text(text)
        with pytest.raises(aptrepo.Refused, match=message):
            aptrepo.verify_checksum(deb, checksum)


def test_attestation_is_pinned_to_workflow_tag_and_commit():
    argv = aptrepo.attestation_argv(Path("x.deb"), "frdminc/r", NEW, "c0ffee")
    joined = " ".join(argv)
    assert (
        "--cert-identity https://github.com/frdminc/r/.github/workflows/"
        f"sudo-deb.yml@refs/tags/{NEW}" in joined
    )
    assert f"--source-ref refs/tags/{NEW}" in joined
    assert "--source-digest c0ffee" in joined
    assert "--deny-self-hosted-runners" in argv


# --- package contents --------------------------------------------------------


def elf(arch: str) -> bytes:
    data = bytearray(64)
    data[:6] = b"\x7fELF\x02\x01"
    data[18:20] = aptrepo.ELF_MACHINES[arch].to_bytes(2, "little")
    return bytes(data)


needs_dpkg = pytest.mark.skipif(
    shutil.which("dpkg-deb") is None, reason="needs dpkg-deb (apt-pages.yml verify)"
)


def staged_kib(stage: Path) -> int:
    """The expected Installed-Size, taken from the tree rather than the archive."""
    return sum(
        1 if p.is_dir() and not p.is_symlink() else -(-p.lstat().st_size // 1024)
        for p in [stage, *stage.rglob("*")]
    )


def test_installed_size_accounting():
    members = {}
    for name, size in (("empty", 0), ("byte", 1), ("kib", 1024), ("over", 1025)):
        members[name] = (tarfile.TarInfo(name), b"x" * size)
    for name, kind, target in (
        ("link", tarfile.SYMTYPE, "secretspec"),
        ("directory", tarfile.DIRTYPE, ""),
    ):
        info = tarfile.TarInfo(name)
        info.type, info.linkname = kind, target
        members[name] = (info, b"")
    # 0 + 1 + 1 + 2 for the files, then one each for the link and the directory.
    assert aptrepo.installed_size(members) == 6


def make_deb(
    directory: Path,
    arch="amd64",
    control_extra="",
    scripts=(),
    extra=None,
    replace=None,
    links=(),
    owner=("--root-owner-group",),
    compression="xz",
    version=VERSION,
    retarget=None,
    installed_size: int | str | None = "auto",
) -> Path:
    """A real package built by dpkg-deb from a synthetic tree.

    ``installed_size`` is written as given, or omitted when ``None``. "auto"
    writes the correct figure for releases that have to declare it.
    """
    stage = directory / "stage"
    files = {}
    for name in sorted(aptrepo.required_files(version)):
        binary = name in aptrepo.EXECUTABLES
        files[name] = (elf(arch) if binary else b"text\n", 0o755 if binary else 0o644)
    files.update(replace or {})
    files.update(extra or {})
    for name, value in files.items():
        if value is not None:
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value[0])
            path.chmod(value[1])
    wanted = dict(aptrepo.required_links(version))
    wanted.update({name: "/etc/shadow" for name in links})
    wanted.update(retarget or {})
    for name, target in wanted.items():
        if target is not None:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            (stage / name).symlink_to(target)
    if installed_size == "auto":
        installed_size = None
        if aptrepo.requires_installed_size(version):
            installed_size = staged_kib(stage)
    size = "" if installed_size is None else f"Installed-Size: {installed_size}\n"
    (stage / "DEBIAN").mkdir()
    (stage / "DEBIAN" / "control").write_text(
        f"Package: sudo-secretspec\nVersion: {version}\nArchitecture: {arch}\n{size}"
        "Maintainer: Synthetic <synthetic@invalid.example>\n"
        f"{control_extra}Description: synthetic\n body\n"
    )
    for name in scripts:
        (stage / "DEBIAN" / name).write_text("#!/bin/sh\n")
        (stage / "DEBIAN" / name).chmod(0o755)
    for path in [stage, *stage.rglob("*")]:
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o755)
    deb = directory / aptrepo.deb_name(version, arch)
    argv = ["dpkg-deb", f"-Z{compression}", *owner, "--build", str(stage), str(deb)]
    subprocess.run(argv, check=True, capture_output=True)
    return deb


@needs_dpkg
def test_new_package_requires_the_collectors_parser(tmp_path):
    version = "0.21.1+sudo.11"
    parser = f"{aptrepo.SHARE}/skills/secretspec/scripts/_vendor/tomli/_parser.py"
    deb = make_deb(tmp_path, version=version, replace={parser: None})
    with pytest.raises(aptrepo.Refused, match="missing files"):
        aptrepo.inspect_deb(deb, version, "amd64")


GIT_HELPER = "usr/bin/git-credential-secretspec"
DOCKER_HELPER = "usr/bin/docker-credential-secretspec"
LINKED = "0.21.1+sudo.12"


@needs_dpkg
@pytest.mark.parametrize("arch", aptrepo.ARCHES)
def test_package_with_helper_links(tmp_path, arch):
    assert aptrepo.required_links(LINKED) == {
        DOCKER_HELPER: "secretspec",
        GIT_HELPER: "secretspec",
    }
    deb = make_deb(tmp_path, arch, version=LINKED)
    aptrepo.inspect_deb(deb, LINKED, arch)


@needs_dpkg
@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"retarget": {GIT_HELPER: None}}, "missing helper links"),
        ({"retarget": {DOCKER_HELPER: None}}, "missing helper links"),
        ({"retarget": {GIT_HELPER: "/usr/bin/secretspec"}}, "links and special"),
        ({"retarget": {GIT_HELPER: "./secretspec"}}, "links and special"),
        ({"retarget": {DOCKER_HELPER: "/etc/shadow"}}, "links and special"),
        ({"retarget": {"usr/bin/secretspec-alias": "secretspec"}}, "links and"),
        (
            {"retarget": {"usr/lib/sudo-secretspec/link": "secretspec"}},
            "links and special",
        ),
        (
            {
                "retarget": {GIT_HELPER: None},
                "extra": {GIT_HELPER: (b"x", 0o755)},
            },
            "outside its paths",
        ),
    ],
)
def test_refused_helper_links(tmp_path, kwargs, message):
    deb = make_deb(tmp_path, version=LINKED, **kwargs)
    with pytest.raises(aptrepo.Refused, match=message):
        aptrepo.inspect_deb(deb, LINKED, "amd64")


@needs_dpkg
@pytest.mark.parametrize("version", ["0.21.1+sudo.10", "0.21.1+sudo.11"])
def test_earlier_release_still_refuses_helper_links(tmp_path, version):
    assert not aptrepo.required_links(version)
    deb = make_deb(tmp_path, version=version, retarget={GIT_HELPER: "secretspec"})
    with pytest.raises(aptrepo.Refused, match="links and special files"):
        aptrepo.inspect_deb(deb, version, "amd64")


@needs_dpkg
@pytest.mark.parametrize("arch", aptrepo.ARCHES)
@pytest.mark.parametrize("offset", [None, -1, 1])
def test_new_package_must_declare_its_installed_size(tmp_path, arch, offset):
    good = make_deb(tmp_path / "good", arch, version=LINKED)
    aptrepo.inspect_deb(good, LINKED, arch)
    field = ["dpkg-deb", "--field", str(good), "Installed-Size"]
    right = int(subprocess.run(field, check=True, capture_output=True).stdout)
    wrong = None if offset is None else right + offset
    deb = make_deb(tmp_path / "bad", arch, version=LINKED, installed_size=wrong)
    with pytest.raises(aptrepo.Refused, match="control installed-size"):
        aptrepo.inspect_deb(deb, LINKED, arch)


@needs_dpkg
@pytest.mark.parametrize("version", ["0.21.1+sudo.10", "0.21.1+sudo.11"])
def test_earlier_release_needs_no_installed_size(tmp_path, version):
    assert not aptrepo.requires_installed_size(version)
    deb = make_deb(tmp_path, version=version, installed_size=None)
    aptrepo.inspect_deb(deb, version, "amd64")


@needs_dpkg
@pytest.mark.parametrize("arch", aptrepo.ARCHES)
@pytest.mark.parametrize("compression", ["xz", "gzip"])
def test_good_package(tmp_path, arch, compression):
    deb = make_deb(tmp_path, arch, compression=compression)
    aptrepo.inspect_deb(deb, VERSION, arch)


@needs_dpkg
@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"scripts": ["postinst"]}, "maintainer"),
        ({"control_extra": "Essential: yes\n"}, "unexpected control fields"),
        ({"control_extra": "Replaces: sudo\n"}, "unexpected control fields"),
        ({"control_extra": "Priority: required\n"}, "priority"),
        ({"extra": {"etc/sudoers.d/x": (b"x", 0o644)}}, "outside its paths"),
        ({"extra": {"usr/bin/sudo": (b"x", 0o755)}}, "outside its paths"),
        ({"links": ["usr/lib/sudo-secretspec/link"]}, "links and special files"),
        (
            {"extra": {"usr/lib/sudo-secretspec/s": (b"x", 0o4755)}},
            "unsafe mode",
        ),
        ({"replace": {aptrepo.BROKER: None}}, "missing files"),
        ({"replace": {aptrepo.OBSERVER: (elf("arm64"), 0o755)}}, "ELF"),
        ({"replace": {aptrepo.ENGINE: (elf("arm64"), 0o755)}}, "ELF"),
        ({"replace": {aptrepo.ENGINE: (elf("amd64"), 0o644)}}, "not executable"),
        (
            {
                "replace": {
                    aptrepo.BROKER: (elf("amd64") + b"sudo-secretspec-test", 0o755)
                }
            },
            "test-boundary",
        ),
    ],
)
def test_bad_package_contents(tmp_path, kwargs, message):
    deb = make_deb(tmp_path, **kwargs)
    with pytest.raises(aptrepo.Refused, match=message):
        aptrepo.inspect_deb(deb, VERSION, "amd64")


@needs_dpkg
@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to give files away")
def test_files_must_be_owned_by_root(tmp_path):
    make_deb(tmp_path)
    os.chown(tmp_path / "stage" / aptrepo.ENGINE, 1000, 1000)
    deb = tmp_path / "owned.deb"
    argv = ["dpkg-deb", "--build", str(tmp_path / "stage"), str(deb)]
    subprocess.run(argv, check=True, capture_output=True)
    with pytest.raises(aptrepo.Refused, match="not owned by root"):
        aptrepo.inspect_deb(deb, VERSION, "amd64")


@needs_dpkg
def test_package_identity_must_match_its_asset_name(tmp_path):
    deb = make_deb(tmp_path)
    with pytest.raises(aptrepo.Refused, match="control version"):
        aptrepo.inspect_deb(deb, "0.21.1+sudo.11", "amd64")
    with pytest.raises(aptrepo.Refused, match="control architecture"):
        aptrepo.inspect_deb(deb, VERSION, "arm64")


@needs_dpkg
def test_damaged_package_is_refused(tmp_path):
    deb = make_deb(tmp_path)
    deb.write_bytes(deb.read_bytes()[:-200])
    with pytest.raises(aptrepo.Refused, match="dpkg-deb"):
        aptrepo.inspect_deb(deb, VERSION, "amd64")


# --- signature status, published state and rollback --------------------------

FPR = "A" * 40
VALID = f"[GNUPG:] VALIDSIG {'B' * 40} 2026-01-01 1 0 4 0 22 10 00 {FPR}\n"


def test_signature_status_requires_the_primary_fingerprint():
    assert aptrepo.require_signer(VALID, {FPR})[0] == "B" * 40
    for status in [
        "",
        VALID + VALID,
        VALID + "[GNUPG:] BADSIG 0 x\n",
        VALID + "[GNUPG:] REVKEYSIG 0 x\n",
    ]:
        with pytest.raises(aptrepo.Refused):
            aptrepo.require_signer(status, {FPR})
    with pytest.raises(aptrepo.Refused):
        aptrepo.require_signer(VALID, {"B" * 40})


def test_short_key_ids_are_not_fingerprints():
    assert aptrepo.normalize_fingerprint("abcd " * 10) == "ABCD" * 10
    with pytest.raises(aptrepo.Refused):
        aptrepo.normalize_fingerprint("ABCD1234ABCD1234")


def test_gnupg_exit_removes_home_on_gpgconf_timeout(monkeypatch):
    seen: dict[str, object] = {}

    def timed_out_run(argv, **kwargs):
        seen["argv"] = argv
        seen["timeout"] = kwargs.get("timeout")
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 30))

    monkeypatch.setattr(aptrepo.subprocess, "run", timed_out_run)
    home: Path | None = None
    with pytest.raises(subprocess.TimeoutExpired), aptrepo.GnuPG() as gpg:
        home = gpg.home
        (home / "key-material").write_bytes(b"ephemeral")
        assert home.exists()

    assert home is not None
    assert not home.exists()
    assert seen["argv"] == ["gpgconf", "--homedir", str(home), "--kill", "all"]
    assert seen["timeout"] == 30


def published(*versions: str) -> aptrepo.Published:
    return aptrepo.Published({v: {"amd64": DIGEST, "arm64": DIGEST} for v in versions})


def test_forward_only():
    new = published(VERSION).versions
    aptrepo.check_forward(VERSION, new, published("0.21.1+sudo.9"), False)
    aptrepo.check_forward(VERSION, new, published(VERSION), False)
    aptrepo.check_forward(VERSION, new, None, True)
    with pytest.raises(aptrepo.Refused, match="rollback"):
        aptrepo.check_forward(VERSION, new, published("0.21.1+sudo.11"), False)
    with pytest.raises(aptrepo.Refused, match="first publication"):
        aptrepo.check_forward(VERSION, new, None, False)
    with pytest.raises(aptrepo.Refused, match="already published"):
        aptrepo.check_forward(VERSION, new, published(VERSION), True)
    changed = {VERSION: {"amd64": "b" * 64, "arm64": DIGEST}}
    with pytest.raises(aptrepo.Refused, match="may not change"):
        aptrepo.check_forward(VERSION, changed, published(VERSION), False)


def test_unreachable_repository_url_must_be_https():
    with pytest.raises(aptrepo.Refused, match="https"):
        aptrepo.http_fetch("http://example.invalid")


def test_release_file_parsing():
    text = f"Suite: stable\nSHA256:\n {DIGEST}  12 main/binary-amd64/Packages\n"
    assert aptrepo.parse_release_file(text) == {
        "main/binary-amd64/Packages": (DIGEST, 12)
    }
    with pytest.raises(aptrepo.Refused):
        aptrepo.parse_release_file("SHA256:\n nonsense\n")


def test_guard_refuses_state_for_another_release(tmp_path, capsys):
    state = tmp_path / "state.json"
    state.write_text('{"tag": "v0.21.1-sudo.9", "candidate": "0.21.1+sudo.9"}')
    argv = ["guard", "--fingerprint", FPR, "--repo", "o/r", "--tag", NEW]
    argv += ["--base-url", "https://example.invalid", "--state", str(state)]
    assert aptrepo.main(argv) == 1
    assert "different release" in capsys.readouterr().err


# --- workflow contract -------------------------------------------------------


def jobs() -> dict[str, str]:
    if not WORKFLOW.exists():
        pytest.skip("CI overlays may remove unrelated workflows")
    body = WORKFLOW.read_text().split("\njobs:\n", 1)[1]
    found: dict[str, str] = {}
    name = ""
    for line in body.splitlines(keepends=True):
        if line.startswith("  ") and line[2:3].isalpha() and line.rstrip()[-1] == ":":
            name = line.strip()[:-1]
            found[name] = ""
        elif name:
            found[name] += line
    return found


def test_only_the_signing_job_sees_the_private_key():
    found = jobs()
    assert set(found) == {"verify", "collect", "sign", "deploy"}
    for name, text in found.items():
        assert ("secrets." in text) == (name == "sign")
        assert ("pages: write" in text) == (name == "deploy")
    assert "environment: apt-signing" in found["sign"]


def test_publication_is_serialized_manual_and_default_branch_only():
    found = jobs()
    text = WORKFLOW.read_text()
    assert "cancel-in-progress: false" in text
    assert "workflow_dispatch" in found["collect"]
    assert "github.event.repository.default_branch" in found["collect"]
    assert "github.run_attempt" in found["deploy"]
    assert found["deploy"].index("aptrepo.py guard") < found["deploy"].index(
        "actions/deploy-pages@"
    )


def test_actions_are_pinned_by_commit():
    jobs()
    for line in WORKFLOW.read_text().splitlines():
        if "uses:" in line:
            reference = line.split("@", 1)[1].split()[0]
            assert len(reference) == 40, line
