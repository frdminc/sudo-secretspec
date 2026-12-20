"""Static checks for the shipped agent skills and the packages that carry them."""

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SKILLS = ROOT / "skills"
DOWNSTREAM = re.compile(
    r"<!-- downstream:start -->.*?<!-- downstream:end -->\n?", re.DOTALL
)


def skill_files():
    return sorted(
        path.relative_to(SKILLS).as_posix()
        for path in SKILLS.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.name != ".DS_Store"
    )


def frontmatter(path):
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), path
    block = text[4 : text.index("\n---\n", 4)]
    return dict(line.split(": ", 1) for line in block.splitlines())


def load_release():
    spec = importlib.util.spec_from_file_location(
        "release_for_skills", ROOT / "packaging/release.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("name", ["secretspec", "sudo-secretspec"])
def test_frontmatter_follows_the_agent_skills_specification(name):
    fields = frontmatter(SKILLS / name / "SKILL.md")
    assert fields["name"] == name
    assert 0 < len(fields["description"]) <= 1024
    assert len(fields.get("compatibility", "")) <= 500
    assert set(fields) <= {
        "name",
        "description",
        "license",
        "compatibility",
        "metadata",
        "allowed-tools",
    }
    # An unquoted value holding ": " is not valid YAML.
    assert all(": " not in value for value in fields.values())


def test_skills_hold_no_symlinks():
    assert [path for path in SKILLS.rglob("*") if path.is_symlink()] == []


def test_relative_links_stay_inside_their_own_skill():
    shipped = set(skill_files())
    for name in shipped:
        if not name.endswith(".md"):
            continue
        source = SKILLS / name
        for target in re.findall(r"\]\(([^)\s]+)\)", source.read_text("utf-8")):
            if re.match(r"[a-z]+:|#", target):
                continue
            resolved = os.path.normpath(source.parent / target.split("#")[0])
            inside = Path(resolved).relative_to(SKILLS).as_posix()
            # Each directory must work when it is installed on its own.
            assert inside in shipped and inside.split("/")[0] == name.split("/")[0], (
                name,
                target,
            )


def test_upstream_subset_names_no_fork_or_site_material():
    text = (SKILLS / "secretspec/SKILL.md").read_text(encoding="utf-8")
    assert text.count("<!-- downstream:start -->") == text.count(
        "<!-- downstream:end -->"
    )
    upstream = DOWNSTREAM.sub("", text).lower()
    for term in (
        "sudo-secretspec",
        "frdminc",
        "references/",
        "secrets-collect",
        "downstream",
    ):
        assert term not in upstream, term


def test_shipped_skills_name_no_site_paths():
    forbidden = re.compile(r"/Users/|/home/[a-z]|~/(ops|src)/|djbclark|site-private")
    for name in skill_files():
        found = forbidden.search((SKILLS / name).read_text(encoding="utf-8"))
        assert found is None, (name, found)


def test_installer_script_ships_every_skill_file(tmp_path):
    subprocess.run(
        ["bash", str(ROOT / "packaging/install-skills.sh"), str(tmp_path)],
        check=True,
    )
    installed = sorted(
        path.relative_to(tmp_path).as_posix()
        for path in tmp_path.rglob("*")
        if path.is_file()
    )
    assert installed == skill_files()
    for name in installed:
        assert (tmp_path / name).read_bytes() == (SKILLS / name).read_bytes()
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o644


def test_linux_media_allowlist_matches_the_skill_files():
    release = load_release()
    prefix = "share/sudo-secretspec/skills/"
    listed = sorted(
        name.removeprefix(prefix)
        for name in release.LINUX_MEDIA_FILES
        if name.startswith(prefix)
    )
    assert listed == skill_files()


def test_published_releases_keep_their_own_media_list():
    release = load_release()
    sudo_10 = release.LINUX_MEDIA_FILES_THROUGH_SUDO_10
    assert not any("/_vendor/" in name for name in sudo_10)
    assert any("/_vendor/" in name for name in release.LINUX_MEDIA_FILES - sudo_10)


@pytest.mark.parametrize("serial", [3, 9])
def test_published_linux_archives_keep_their_original_file_set(serial):
    release = load_release()
    files = release.linux_media_files(release.Release(serial=serial))
    assert files == release.LINUX_MEDIA_FILES_THROUGH_SUDO_9
    assert sum("/skills/" in name for name in files) == 1


def test_new_linux_archives_require_the_unified_skill():
    release = load_release()
    files = release.linux_media_files(release.Release(serial=10))
    assert "share/sudo-secretspec/skills/secretspec/SKILL.md" in files


@pytest.mark.parametrize(
    "script",
    [
        "packaging/build-linux-artifact.sh",
        "packaging/build-deb.sh",
        "scripts/debian-smoke.sh",
        "nix/package.nix",
        "nix/secretspec.nix",
        ".github/workflows/test-boundary.yml",
    ],
)
def test_package_builders_use_the_shared_skill_installer(script):
    path = ROOT / script
    if not path.is_file():
        pytest.skip("workflow stripped by the CI overlay")
    text = path.read_text(encoding="utf-8")
    assert "packaging/install-skills.sh" in text
    assert "skills/sudo-secretspec/SKILL.md" not in text


def test_homebrew_formula_installs_both_skill_directories():
    text = (ROOT / "packaging/homebrew/sudo-secretspec.rb").read_text("utf-8")
    assert '.install "skills/secretspec", "skills/sudo-secretspec"' in text


def test_secretspec_is_canonical_and_downstream_markers_are_balanced():
    text = (SKILLS / "secretspec/SKILL.md").read_text(encoding="utf-8")
    markers = re.findall(r"<!-- downstream:(start|end) -->", text)
    assert markers == ["start", "end"] * (len(markers) // 2) and markers
    for heading in (
        "## 2. Managed mode",
        "## 3. Project mode",
        "## 4. Team sharing (SOPS/age)",
    ):
        assert heading in text


def test_sudo_secretspec_entry_is_a_deprecated_thin_shim():
    skill_path = SKILLS / "sudo-secretspec/SKILL.md"
    fields = frontmatter(skill_path)
    assert "deprecated" in fields["description"].lower()
    assert "secretspec" in fields["description"]
    text = skill_path.read_text(encoding="utf-8")
    assert "**Deprecated:**" in text
    assert "`../secretspec/SKILL.md`" in text
    assert len(text.splitlines()) <= 60
    helper = (SKILLS / "sudo-secretspec/scripts/secrets-collect.py").read_text(
        encoding="utf-8"
    )
    assert "deprecated" in helper.lower()
    assert '"secretspec", "scripts", "secrets-collect.py"' in helper
