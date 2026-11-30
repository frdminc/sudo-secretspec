#!/usr/bin/env bash
# Install the stable fork bottle and retain one verified keg.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# -le 1 ]] || die "Usage: ${0##*/} [required-release-version]"
[[ $EUID != 0 ]] || die "Run Homebrew as your usual account."
tap=frdminc/sudo-secretspec
formula=$tap/sudo-secretspec
brew tap "$tap"
brew trust --formula "$formula"
info=$(brew info --json=v2 "$formula")
field() { plutil -extract "formulae.0.$1" raw -o - - <<<"$info"; }
[[ $(field full_name) == "$formula" ]] || die "Unexpected Homebrew formula."
version=$(field versions.stable)
revision=$(field revision)
[[ $version =~ ^[0-9][0-9A-Za-z.+_-]*$ && $revision =~ ^[0-9]+$ ]] || die "Invalid bottle version."
[[ $# == 0 || $1 == "$version" ]] || die "This checkout requires $1. The tap offers $version."
rack=$(brew --cellar "$formula")
[[ $rack == /*/sudo-secretspec ]] || die "Cannot identify the sudo-secretspec Cellar directory."
target=$rack/$version
if [[ $revision != 0 ]]; then target+=_$revision; fi

shopt -s nullglob
installed=()
list_kegs() {
    local keg receipt_tap
    installed=()
    for keg in "$rack"/*; do
        [[ -d $keg ]] || continue
        [[ -f $keg/INSTALL_RECEIPT.json ]] || die "Unrecognized directory in $rack: $keg"
        receipt_tap=$(plutil -extract source.tap raw -o - "$keg/INSTALL_RECEIPT.json")
        [[ $receipt_tap == "$tap" ]] || die "The keg at $keg belongs to another tap."
        [[ ${keg##*/} != HEAD-* ]] || die "The rack contains a HEAD build. Resolve the HEAD/stable choice before installing."
        installed+=("$keg")
    done
}
list_kegs
if [[ ! -d $target ]]; then
    action=install
    if [[ ${#installed[@]} -gt 0 ]]; then
        [[ $(field pinned) != true ]] || die "The installed sudo-secretspec is pinned. Review the pin before upgrading."
        action=upgrade
    fi
    args=("$action" --force-bottle)
    if [[ $action == install ]]; then
        brew_prefix=$(brew --prefix)
        upstream_cli=$brew_prefix/opt/secretspec/bin/secretspec
        if [[ -x $upstream_cli && $brew_prefix/bin/secretspec -ef $upstream_cli ]]; then
            args+=(--skip-link)
            printf 'Upstream SecretSpec is linked. Use %s/bin/secretspec for the fork.\n' "$target"
        fi
    fi
    # Retain the working keg until the replacement has passed both CLI checks.
    HOMEBREW_SUDO_SECRETSPEC_CHECKED_UPGRADE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_AUTO_UPDATE=1 brew "${args[@]}" "$formula"
fi

prefix=$(brew --prefix "$formula")
[[ $prefix -ef $target ]] || die "The active Homebrew prefix does not select $target. Previous kegs have been retained."
[[ -x $target/bin/secretspec && $("$target/bin/secretspec" --version) == "secretspec $version" ]] ||
    die "The fork client failed verification. Previous kegs have been retained."
[[ -x $target/libexec/sudo-secretspec && $("$target/libexec/sudo-secretspec" --version) == "sudo-secretspec $version" ]] ||
    die "The broker installer failed verification. Previous kegs have been retained."

list_kegs
if [[ ${#installed[@]} -gt 1 ]]; then
    brew cleanup "$formula"
    list_kegs
fi
[[ ${#installed[@]} == 1 && ${installed[0]} == "$target" ]] ||
    die "Homebrew retained additional sudo-secretspec kegs. Review 'brew cleanup -n $formula' and any pin or keepme references."
printf 'Verified one Homebrew installation: sudo-secretspec %s\n' "${target##*/}"
