#!/usr/bin/env bash
# Install the stable fork bottle and retain one verified keg.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
# A bottle unless the caller asks for a source build; never a silent fallback.
build=--force-bottle
if [[ ${1:-} == --build-from-source ]]; then
    build=$1
    shift
fi
[[ $# -le 1 && ${1:-} != -* ]] || die "Usage: ${0##*/} [--build-from-source] [required-release-version]"
[[ $EUID != 0 ]] || die "Run Homebrew as your usual account."
tap=frdminc/sudo-secretspec
formula=$tap/sudo-secretspec
origin=https://github.com/frdminc/homebrew-sudo-secretspec
brew tap "$tap"

# Install only from a current, unmodified copy of the official tap. Local work in
# it is reported, never reset or replaced.
repo=$(brew --repository "$tap")
tap_git() { git -C "$repo" "$@"; }
url=$(tap_git config --get remote.origin.url) || die "Cannot read the origin of the tap in $repo."
case ${url%.git} in
    "$origin" | git@github.com:frdminc/homebrew-sudo-secretspec | ssh://git@github.com/frdminc/homebrew-sudo-secretspec) ;;
    *) die "The $tap tap comes from $url, not $origin. Review $repo; it has not been changed." ;;
esac
[[ $(tap_git symbolic-ref --quiet --short HEAD) == main ]] ||
    die "The tap checkout in $repo is not on its main branch. Review it; it has not been changed."
changes=$(tap_git status --porcelain)
[[ -z $changes ]] || die "The tap checkout in $repo has local changes. Move them elsewhere, then rerun."
tap_git fetch --quiet origin main || die "Cannot refresh the tap. Nothing was installed."
tap_git merge --quiet --ff-only FETCH_HEAD || die "The tap in $repo cannot be fast-forwarded. It has not been reset."
[[ $(tap_git rev-parse HEAD) == "$(tap_git rev-parse FETCH_HEAD)" ]] ||
    die "The tap in $repo has local commits. Review them; they have not been removed."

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
brew_prefix=$(brew --prefix)
opt=$brew_prefix/opt/sudo-secretspec
linked=$brew_prefix/var/homebrew/linked/sudo-secretspec

# Succeeds when both programs in the target keg report the expected version.
reason=
check_target() {
    reason="The fork client failed verification."
    [[ -x $target/bin/secretspec && $("$target/bin/secretspec" --version 2>/dev/null) == "secretspec $version" ]] ||
        return 1
    reason="The broker installer failed verification."
    [[ -x $target/libexec/sudo-secretspec &&
        $("$target/libexec/sudo-secretspec" --version 2>/dev/null) == "sudo-secretspec $version" ]]
}

# The installation to return to if the replacement is rejected.
list_kegs
previous=
was_linked=false
if [[ -e $linked ]]; then was_linked=true; fi
for keg in ${installed[@]+"${installed[@]}"}; do
    [[ $keg -ef $target ]] && continue
    if [[ -z $previous || $keg -ef $opt ]]; then previous=$keg; fi
done

# Take a failed target keg out of service and make the previous keg active again.
# The failed keg is moved aside, not deleted, so that a rerun installs afresh.
reject_target() {
    local aside
    if [[ -d $target ]]; then
        if [[ -e $linked && $linked -ef $target ]]; then
            brew unlink "$formula" >&2 || die "Cannot unlink the failed keg $target. Run 'brew unlink $formula'."
        fi
        aside=$brew_prefix/var/sudo-secretspec-rejected/${target##*/}-$(date +%Y%m%d%H%M%S)-$$
        mkdir -p "${aside%/*}"
        mv "$target" "$aside"
        printf 'Moved the failed keg to %s\n' "$aside" >&2
    fi
    if [[ -z $previous ]]; then
        # Only this formula's own pointer, and only when it now leads nowhere.
        if [[ -L $opt && ! -e $opt ]]; then rm "$opt"; fi
        return 0
    fi
    if $was_linked && ! [[ -e $linked && $linked -ef $previous ]]; then
        brew link "$formula" >&2 || printf "Run 'brew link %s' to restore its commands.\n" "$formula" >&2
    fi
    if ! [[ $opt -ef $previous ]]; then ln -sfn "$previous" "$opt"; fi
    [[ $opt -ef $previous ]] || die "Could not make $previous active again. Run 'brew link $formula'."
    printf 'The previous installation, %s, is active.\n' "${previous##*/}" >&2
}

# A target left behind by an interrupted or failed run is replaced.
if [[ -d $target ]] && ! check_target; then
    printf '%s Replacing the existing %s keg.\n' "$reason" "${target##*/}" >&2
    reject_target
    list_kegs
fi
if [[ ! -d $target ]]; then
    action=install
    if [[ ${#installed[@]} -gt 0 ]]; then
        [[ $(field pinned) != true ]] || die "The installed sudo-secretspec is pinned. Review the pin before upgrading."
        action=upgrade
    fi
    args=("$action" "$build")
    if [[ $action == install ]]; then
        upstream_cli=$brew_prefix/opt/secretspec/bin/secretspec
        if [[ -x $upstream_cli && $brew_prefix/bin/secretspec -ef $upstream_cli ]]; then
            args+=(--skip-link)
            printf 'Upstream SecretSpec is linked. Use %s/bin/secretspec for the fork.\n' "$target"
        fi
    fi
    # Retain the working keg until the replacement has passed both CLI checks.
    if ! HOMEBREW_SUDO_SECRETSPEC_CHECKED_UPGRADE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_AUTO_UPDATE=1 \
        brew "${args[@]}" "$formula"; then
        reject_target
        die "Homebrew could not $action $version. Fix the error above, then rerun."
    fi
    if [[ -d $target ]] && ! check_target; then
        reject_target
        die "$reason The replacement is not active. Rerun after the release is corrected."
    fi
fi

prefix=$(brew --prefix "$formula")
[[ $prefix -ef $target ]] || die "The active Homebrew prefix does not select $target. Previous kegs have been retained."
check_target || die "$reason Previous kegs have been retained."

list_kegs
if [[ ${#installed[@]} -gt 1 ]]; then
    brew cleanup "$formula"
    list_kegs
fi
[[ ${#installed[@]} == 1 && ${installed[0]} == "$target" ]] ||
    die "Homebrew retained additional sudo-secretspec kegs. Review 'brew cleanup -n $formula' and any pin or keepme references."
printf 'Verified one Homebrew installation: sudo-secretspec %s\n' "${target##*/}"
