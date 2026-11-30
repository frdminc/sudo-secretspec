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
# An automatic update could move or switch the tap before it is inspected. A
# detached analytics process would keep the lock below after this script exits.
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1

# One run at a time. Homebrew commands inherit the lock, so it also covers one
# that outlives an interrupted run. A bare brew command does not take it.
brew_prefix=$(brew --prefix)
state=$brew_prefix/var/sudo-secretspec-install
pending=$state/pending
mkdir -p "$state"
exec 9>>"$state/lock"
/usr/bin/perl -e 'use Fcntl qw(:flock); open(my $lock, ">>&=", 9) or exit 2; exit(flock($lock, LOCK_EX | LOCK_NB) ? 0 : 1)' ||
    die "Another sudo-secretspec installation holds $state/lock. Wait for it to finish, then rerun."
brew tap "$tap"

# Install only from a current, unmodified copy of the official tap. Local work in
# it is reported, never reset or replaced.
repo=$(brew --repository "$tap")
# Without the lock descriptor: Git can leave maintenance running in the background.
tap_git() { git -C "$repo" "$@" 9>&-; }
url=$(tap_git config --get remote.origin.url) || die "Cannot read the origin of the tap in $repo."
case ${url%.git} in
    "$origin" | git@github.com:frdminc/homebrew-sudo-secretspec | ssh://git@github.com/frdminc/homebrew-sudo-secretspec) ;;
    *) die "The $tap tap comes from $url, not $origin. Review $repo; it has not been changed." ;;
esac
[[ $(tap_git symbolic-ref --quiet --short HEAD) == main ]] ||
    die "The tap checkout in $repo is not on its main branch. Review it; it has not been changed."
changes=$(tap_git status --porcelain --untracked-files=all)
[[ -z $changes ]] || die "The tap checkout in $repo has local changes. Move them elsewhere, then rerun."
tap_git fetch --quiet origin main || die "Cannot refresh the tap. Nothing was installed."
tap_git merge --quiet --ff-only FETCH_HEAD || die "The tap in $repo cannot be fast-forwarded. It has not been reset."
[[ $(tap_git rev-parse HEAD) == "$(tap_git rev-parse FETCH_HEAD)" ]] ||
    die "The tap in $repo has local commits. Review them; they have not been removed."

brew trust --formula "$formula"
rack=$(brew --cellar)/sudo-secretspec
[[ $rack == /*/sudo-secretspec ]] || die "Cannot identify the sudo-secretspec Cellar directory."
opt=$brew_prefix/opt/sudo-secretspec
linked=$brew_prefix/var/homebrew/linked/sudo-secretspec

# Succeeds when both programs in a keg report the expected version.
reason=
check_keg() { # keg version
    reason="The fork client failed verification."
    [[ -x $1/bin/secretspec && $("$1/bin/secretspec" --version 2>/dev/null) == "secretspec $2" ]] || return 1
    reason="The broker installer failed verification."
    [[ -x $1/libexec/sudo-secretspec &&
        $("$1/libexec/sudo-secretspec" --version 2>/dev/null) == "sudo-secretspec $2" ]]
}

# Select the earlier keg again, as it was: linked only if it was linked.
restore() { # earlier-keg was-linked
    local earlier=$1 was_linked=$2
    if [[ -L $linked && ! -e $linked ]]; then rm -f "$linked"; fi
    if [[ -z $earlier || ! -d $earlier ]]; then
        if [[ -L $opt && ! -e $opt ]]; then rm -f "$opt"; fi
        [[ -z $earlier ]] || die "The earlier keg $earlier is gone. Rerun to install again."
        return 0
    fi
    if [[ $was_linked == true ]] && ! [[ -e $linked && $linked -ef $earlier ]]; then
        brew link "$formula" >&2 || true
    fi
    if ! [[ $opt -ef $earlier ]]; then ln -sfn "$earlier" "$opt" || true; fi
    if ! [[ $opt -ef $earlier ]] ||
        { [[ $was_linked == true ]] && ! [[ -e $linked && $linked -ef $earlier ]]; }; then
        die "The earlier installation $earlier was only partly restored. Run 'brew link $formula' and check $opt."
    fi
    check_keg "$earlier" "$(keg_version "$earlier")" ||
        die "The earlier keg $earlier is selected again, but it also fails verification."
    printf 'The previous installation, %s, is active.\n' "${earlier##*/}" >&2
}
keg_version() { local name=${1##*/}; printf '%s' "${name%_*}"; }

# Remove a keg that the recorded run created, then select the earlier one.
discard() { # keg earlier-keg was-linked
    local keg=$1 receipt_tap
    if [[ -e $keg || -L $keg ]]; then
        [[ -d $keg && ! -L $keg ]] || die "$keg is not a keg directory. Review it, then remove $pending."
        receipt_tap=$(plutil -extract source.tap raw -o - "$keg/INSTALL_RECEIPT.json" 2>/dev/null) || receipt_tap=
        [[ -z $receipt_tap || $receipt_tap == "$tap" ]] || die "The keg at $keg belongs to another tap."
        if [[ -e $linked && $linked -ef $keg ]]; then
            brew unlink "$formula" >&2 || die "Cannot unlink the failed keg $keg. Run 'brew unlink $formula', then rerun."
        fi
        rm -rf "$keg" || die "Cannot remove the failed keg $keg. Remove it, then rerun."
        printf 'Removed the unverified %s keg.\n' "${keg##*/}" >&2
    fi
    restore "$2" "$3"
}

# A pending record names a keg that did not exist before the run that wrote it.
# Unless that keg is complete, selected and verified, it is removed.
recover() {
    local keg earlier was_linked
    [[ -f $pending ]] || return 0
    { read -r keg && read -r earlier && read -r was_linked; } <"$pending" ||
        die "Cannot read $pending. Review $rack, then remove that file."
    [[ ${keg%/*} == "$rack" && ${keg##*/} =~ ^[0-9][0-9A-Za-z.+_-]*$ &&
        (-z $earlier || ${earlier%/*} == "$rack") ]] ||
        die "Unexpected paths in $pending. Review $rack, then remove that file."
    if ! { [[ -f $keg/INSTALL_RECEIPT.json && $opt -ef $keg ]] &&
        { [[ $was_linked != true ]] || [[ $linked -ef $keg ]]; } &&
        check_keg "$keg" "$(keg_version "$keg")"; }; then
        printf 'Recovering from an unfinished installation of %s.\n' "${keg##*/}" >&2
        discard "$keg" "$earlier" "$was_linked"
    fi
    rm -f "$pending"
}
recover

info=$(brew info --json=v2 "$formula")
field() { plutil -extract "formulae.0.$1" raw -o - - <<<"$info"; }
[[ $(field full_name) == "$formula" ]] || die "Unexpected Homebrew formula."
version=$(field versions.stable)
revision=$(field revision)
[[ $version =~ ^[0-9][0-9A-Za-z.+_-]*$ && $revision =~ ^[0-9]+$ ]] || die "Invalid bottle version."
[[ $# == 0 || $1 == "$version" ]] || die "This checkout requires $1. The tap offers $version."
target=$rack/$version
if [[ $revision != 0 ]]; then target+=_$revision; fi

shopt -s nullglob
installed=()
list_kegs() {
    local keg receipt_tap
    installed=()
    for keg in "$rack"/*; do
        [[ -d $keg ]] || continue
        [[ -f $keg/INSTALL_RECEIPT.json ]] ||
            die "Unrecognized directory in $rack: $keg. It has been left unchanged. Review it, move it out of the Cellar, then rerun."
        receipt_tap=$(plutil -extract source.tap raw -o - "$keg/INSTALL_RECEIPT.json")
        [[ $receipt_tap == "$tap" ]] || die "The keg at $keg belongs to another tap."
        [[ ${keg##*/} != HEAD-* ]] || die "The rack contains a HEAD build. Resolve the HEAD/stable choice before installing."
        installed+=("$keg")
    done
}
newest_of() { printf '%s\n' "$@" | sort -V | tail -n 1; }
# "true" for a poured bottle, "false" for a source build.
poured() { plutil -extract poured_from_bottle raw -o - "$1/INSTALL_RECEIPT.json" 2>/dev/null || echo unknown; }

# The installation to return to if the replacement fails: the linked keg, else
# the selected one, else the newest.
list_kegs
others=()
linked_keg=
selected_keg=
for keg in ${installed[@]+"${installed[@]}"}; do
    name=${keg##*/}
    [[ $name == "${target##*/}" || $(newest_of "$name" "${target##*/}") != "$name" ]] ||
        die "A newer sudo-secretspec keg, $name, is installed than the ${target##*/} the tap offers. Nothing was changed."
    [[ $keg -ef $target ]] && continue
    others+=("$name")
    if [[ $linked -ef $keg ]]; then linked_keg=$keg; fi
    if [[ $opt -ef $keg ]]; then selected_keg=$keg; fi
done
previous=${linked_keg:-$selected_keg}
if [[ -z $previous && ${#others[@]} -gt 0 ]]; then previous=$rack/$(newest_of "${others[@]}"); fi
was_linked=false
if [[ -n $linked_keg ]]; then was_linked=true; fi

record_failure() { # message
    printf 'time=%s\nversion=%s\naction=%s\nreason=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "${target##*/}" "$action" "$1" >"$state/last-failure.new"
    mv -f "$state/last-failure.new" "$state/last-failure"
}
interrupted() {
    trap - INT TERM HUP
    printf 'Interrupted.\n' >&2
    recover
    exit 130
}

if [[ -e $target || -L $target ]]; then
    # Not created by this run, so never removed or moved by it.
    check_keg "$target" "$version" ||
        die "$reason The keg at $target was already there, so it has been left unchanged. Review it, move it out of the Cellar, then rerun."
    [[ $build != --build-from-source || $(poured "$target") != true ]] ||
        die "$target was poured from a bottle, so nothing was built. Move it out of the Cellar to build $version from source."
else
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
        fi
    fi
    printf '%s\n' "$target" "$previous" "$was_linked" >"$pending.new"
    mv -f "$pending.new" "$pending"
    trap interrupted INT TERM HUP
    # Retain the working keg until the replacement has passed both CLI checks.
    status=0
    HOMEBREW_SUDO_SECRETSPEC_CHECKED_UPGRADE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 \
        brew "${args[@]}" "$formula" || status=$?
    failure=
    if [[ $status != 0 ]]; then
        failure="Homebrew could not $action $version. Fix the error above, then rerun."
    elif [[ -d $target ]]; then
        if ! check_keg "$target" "$version"; then
            failure="$reason The replacement is not active. Rerun after the release is corrected."
        elif ! [[ $opt -ef $target ]]; then
            failure="Homebrew installed $version but did not select it. Rerun, and review the output above."
        fi
    fi
    if [[ -n $failure ]]; then
        record_failure "$failure"
        discard "$target" "$previous" "$was_linked"
        rm -f "$pending"
        die "$failure"
    fi
    trap - INT TERM HUP
    rm -f "$pending"
fi

prefix=$(brew --prefix "$formula")
[[ $prefix -ef $target ]] ||
    die "The active Homebrew prefix does not select $target. Previous kegs have been retained. Run 'brew link $formula', then rerun."
check_keg "$target" "$version" || die "$reason Previous kegs have been retained."

# Removes earlier kegs and this formula's outdated downloads, nothing else.
brew cleanup "$formula"
list_kegs
[[ ${#installed[@]} == 1 && ${installed[0]} == "$target" ]] ||
    die "Homebrew retained additional sudo-secretspec kegs. Review 'brew cleanup -n $formula' and any pin or keepme references."
rm -f "$state/last-failure"
case $(poured "$target") in
    true) provenance="release bottle" ;;
    false) provenance="built from source" ;;
    *) provenance="origin not recorded" ;;
esac
printf 'Verified one Homebrew installation: sudo-secretspec %s (%s)\n' "${target##*/}" "$provenance"
if ! [[ $brew_prefix/bin/secretspec -ef $opt/bin/secretspec ]]; then
    printf 'The secretspec command in %s/bin is not this fork. Run the fork as %s/bin/secretspec\n' "$brew_prefix" "$opt"
fi
