# sudo-secretspec APT repository (0.21.1-sudo.10+)

A dedicated, signed APT repository for the downstream `.deb` packages, served by
GitHub Pages from `frdminc/sudo-secretspec`. It exists once an operator has
provisioned a signing key and run the first publication; releases before
0.21.1-sudo.10 carry no `.deb` assets and cannot be published.

| Item | Value |
| --- | --- |
| URL | `https://frdminc.github.io/sudo-secretspec` |
| Suite / component | `stable` / `main` |
| Architectures | `amd64`, `arm64` |
| Package | `sudo-secretspec`, versions `X.Y.Z+sudo.N` |
| Public key | `sudo-secretspec-archive-keyring.pgp` (binary) at the repository root |

## Install (0.21.1-sudo.10+)

Get the archive key fingerprint from the operator through a channel that does
not depend on this repository or its web site. A fingerprint copied from the
same server as the key proves nothing.

```bash
sudo apt-get install ca-certificates curl gpg
curl -fsSLO https://frdminc.github.io/sudo-secretspec/sudo-secretspec-archive-keyring.pgp
# Compare the full fingerprint; stop if it differs or if more than one key is listed.
gpg --show-keys --with-fingerprint sudo-secretspec-archive-keyring.pgp
sudo install -D -m 0644 sudo-secretspec-archive-keyring.pgp \
  /etc/apt/keyrings/sudo-secretspec-archive-keyring.pgp

sudo tee /etc/apt/sources.list.d/sudo-secretspec.sources >/dev/null <<'SOURCES'
Types: deb
URIs: https://frdminc.github.io/sudo-secretspec
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/sudo-secretspec-archive-keyring.pgp
SOURCES

sudo apt-get update
sudo apt-get install sudo-secretspec
```

`Signed-By` limits the key to this repository. Do not put it in
`/etc/apt/trusted.gpg.d` and do not use `apt-key`.

Optionally keep this repository from ever supplying any other package, in
`/etc/apt/preferences.d/sudo-secretspec.pref`:

```
Package: *
Pin: origin frdminc.github.io
Pin-Priority: 1

Package: sudo-secretspec
Pin: origin frdminc.github.io
Pin-Priority: 500
```

The pin matches the host name, so it also covers any other repository you take
from `frdminc.github.io`.

Upgrade with `sudo apt-get update && sudo apt-get install --only-upgrade
sudo-secretspec`. Installing or upgrading the package never configures a vault
or edits sudoers; run the broker installer explicitly, as documented for the
Linux installer media.

Packages declare `Installed-Size` (0.21.1-sudo.12+). Earlier packages do not,
and APT counts a missing figure as zero. Upgrading from one therefore reports the
whole new size as additional disk space (about 77 MB on arm64), far more than the
real growth, and an upgrade between two earlier packages reports 0 B. Between two
packages that declare the field, APT reports the difference.

## Install a release package directly

For 0.21.1-sudo.10 and later, download the package for the machine’s Debian
architecture and verify its GitHub build attestation before giving it to APT.
Use a recent authenticated GitHub CLI. Run these commands in Bash. This route
installs one version. Configure the signed repository above to receive updates.

```bash
(
    set -euo pipefail
    repo=frdminc/sudo-secretspec
    tag=v0.21.1-sudo.10
    arch=$(dpkg --print-architecture)
    case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
    version=${tag#v}
    deb="sudo-secretspec_${version/-sudo./+sudo.}_${arch}.deb"
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cd "$work"
    gh release download "$tag" --repo "$repo" --pattern "$deb" --pattern "$deb.sha256"
    sha256sum --check "$deb.sha256"
    ref="refs/tags/$tag"
    commit=$(gh api "repos/$repo/commits/$tag" --jq .sha)
    gh attestation verify "$deb" --repo "$repo" --source-ref "$ref" --source-digest "$commit" \
        --cert-identity "https://github.com/$repo/.github/workflows/sudo-deb.yml@$ref" \
        --deny-self-hosted-runners
    sudo apt-get install "./$deb"
)
```

## Operator provisioning (once)

Nothing below is done by any script in this repository.

1. **Create a dedicated signing key** on a trusted machine, used for nothing
   else. Ed25519 or RSA 3072 bits or more, with a passphrase and an expiry
   comfortably beyond the metadata lifetime (180 days), for example two years:

   ```bash
   gpg --quick-generate-key 'sudo-secretspec APT archive' ed25519 cert 5y
   gpg --list-secret-keys --with-fingerprint 'sudo-secretspec APT archive'
   ```

   Use the displayed primary fingerprint to add a dedicated signing subkey with
   `gpg --quick-add-key PRIMARY_FINGERPRINT ed25519 sign 1y`. Keep the primary
   key offline and renew the signing subkey before its remaining life reaches
   the metadata lifetime. Keep an encrypted recovery copy and the revocation certificate. Record the full
   primary key fingerprint from this machine; that is the independently
   verified value users compare against.

2. **Settings → Pages**: set the source to **GitHub Actions**. The Pages site is
   dedicated to this repository: each deployment replaces all of it.

3. **Settings → Environments**:

   | Environment | Protection | Holds |
   | --- | --- | --- |
   | `apt-signing` | deployment branches: `sudo-main` only; required reviewer recommended | secrets `APT_SIGNING_KEY`, `APT_SIGNING_PASSPHRASE` |
   | `github-pages` | deployment branches: `sudo-main` only | nothing |

   The branch restriction is what protects the key: a workflow edited on another
   branch must not be able to enter `apt-signing`. Do not store the key as a
   repository or organization secret.

   - `APT_SIGNING_KEY`: the ASCII-armored signing subkey export
     (`gpg --armor --export-secret-subkeys PRIMARY_FINGERPRINT`). Pipe it straight into
     `gh secret set APT_SIGNING_KEY --env apt-signing --repo frdminc/sudo-secretspec`;
     do not pass it as an argument or leave a copy in a file.
   - `APT_SIGNING_PASSPHRASE`: its passphrase.

4. **Repository variables** (Settings → Secrets and variables → Actions →
   Variables; repository level, because the unprivileged jobs read them too):

   - `APT_SIGNING_FINGERPRINT`: the full primary key fingerprint (40 or 64 hex
     digits, spaces allowed). Type it from your own record, not from workflow
     output.
   - `APT_SIGNING_PREVIOUS_FINGERPRINT`: leave unset except during a key change.

## Publishing

Manual only, from the default branch, after the release's
`sudo-deb.yml` run has attached all four assets
(`sudo-secretspec_<deb-version>_<arch>.deb` and `.deb.sha256` for both
architectures):

```bash
# The very first publication only: add -f bootstrap=true
gh workflow run apt-pages.yml --repo frdminc/sudo-secretspec --ref sudo-main \
  -f tag=v0.21.1-sudo.10
```

The jobs of `.github/workflows/apt-pages.yml`:

| Job | Access | Does |
| --- | --- | --- |
| `verify` | read | unit tests and the synthetic APT test on Debian 12, Debian 13 and Ubuntu 24.04 |
| `collect` | read | picks the releases, verifies the packages and the published state, writes the unsigned repository |
| `sign` | `apt-signing` secrets | signs `InRelease` and `Release.gpg`, checks both with the public key alone |
| `deploy` | Pages write | repeats the rollback checks, then deploys |

`verify` also runs on pull requests and `sudo-main` pushes that touch these
files; the other jobs never do.

### What is checked

For every release that goes into the index (the newest `retain`, default 2):

- The release is published, is not a prerelease, and carries exactly the four
  expected `.deb` assets.
- The tag's commit is on the default branch.
- Each `.sha256` file is a single record for its package and matches it.
- `gh attestation verify` accepts each package only if
  `sudo-deb.yml` produced it on a GitHub-hosted runner, at that tag and commit.
- The package contents: name, version and architecture match the asset name; no
  maintainer scripts, conffiles or triggers; no `Essential`, `Replaces`,
  `Provides`, `Conflicts`, `Breaks` or `Pre-Depends`; only root-owned regular
  files and directories without set-id or group/world write bits; files only at
  `/usr/bin/secretspec`, `/usr/lib/sudo-secretspec/` and
  `/usr/share/doc/sudo-secretspec/`; the executables are ELF files for the
  architecture; the broker is not a test-boundary build.
- From 0.21.1-sudo.12, a package must also hold exactly two root-owned symbolic
  links, `/usr/bin/git-credential-secretspec` and
  `/usr/bin/docker-credential-secretspec`, each with the target `secretspec`.
  Every other link is refused, and earlier releases may hold no link at all.

A package change that adds a maintainer script, a control field or an install
location therefore needs a matching change to
`packaging/apt-repository/aptrepo.py`.

### Rollback and race protection

- The requested tag must be the newest release that carries any `.deb` asset.
- The live `InRelease` must verify against the configured fingerprint, and the
  requested version must not be older than anything it lists.
- A version already published must have byte-identical packages. If a build
  changes, cut a new serial.
- A missing live repository is an error unless `bootstrap` is set, and
  `bootstrap` is an error when a repository exists. A network or server error is
  never treated as "nothing published".
- Publications share one concurrency group and are not cancelled while running.
  A newer pending run replaces an older pending one.
- `deploy` repeats the release and live-state checks, and refuses "Re-run failed
  jobs". Start a new run or re-run all jobs.

To withdraw a bad release, publish a **newer** serial with the fix. APT does not
downgrade installed packages, and this workflow does not publish backwards, even
after the bad release is deleted.

Limit: GitHub Pages is cached for some minutes. If the newest release is deleted
and an older one is published within that window, a cached copy could hide the
newer published version.

### Metadata lifetime

`Release` carries `Valid-Until`, 180 days after publication, so a stale or
replayed copy stops being accepted. Run the workflow again for the newest tag
before then (same tag, without `bootstrap`); it verifies everything again and
re-signs. If it lapses, `apt-get update` reports the repository as expired.
Signing refuses a key that expires before the metadata would.

The indexes are also published under `by-hash/SHA256/`, including the previous
publication's, so a client updating during a deployment gets a consistent set.

## Changing the key

Clients trust only the key file they installed, so announce a change, with the
new fingerprint, through the same independent channel, and have users replace the
keyring file before or just after the switch. In the repository:

1. Set `APT_SIGNING_PREVIOUS_FINGERPRINT` to the old fingerprint and
   `APT_SIGNING_FINGERPRINT` to the new one; replace the two secrets.
2. Publish the newest tag.
3. Delete `APT_SIGNING_PREVIOUS_FINGERPRINT`.

To only extend an expiring key's date, update `APT_SIGNING_KEY`, publish, and
have users download the keyring again; the fingerprint does not change.

If the key is compromised, revoke it, disable the workflow and tell users to
remove the source and keyring before provisioning a new key. The previous
fingerprint variable must not name a compromised key.

## Testing locally

```bash
# Portable checks; the package tests skip without dpkg-deb.
uv run --python 3.13 --with pytest python \
  -m pytest tests/sudo_packaging/test_apt_repository.py -q

# Real APT against a locally signed index, in a disposable container.
podman run --rm -v "$PWD:/src:ro" debian:13 sh -c \
  'apt-get update -qq && apt-get install -y --no-install-recommends apt-utils gnupg gpgv python3 python3-pytest &&
   python3 -B -m pytest -p no:cacheprovider /src/tests/sudo_packaging/test_apt_repository.py -q &&
   APT_SMOKE_DISPOSABLE=1 python3 -B /src/packaging/apt-repository/smoke.py'
```

The smoke generates throwaway keys and synthetic packages, serves the repository
on the container's loopback interface, then installs, updates and upgrades with
`Signed-By`. Add `--real-deb /path/to/sudo-secretspec_<version>_<arch>.deb` to
install and run a native package from the signed test repository. It confirms that APT's ordinary verification refuses altered signed
metadata, an altered index, an altered package and a repository signed by another
key.
