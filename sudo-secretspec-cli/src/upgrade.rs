//! Activate the installed boundary from the package already on the machine.
//!
//! `upgrade` is the stable operator command from the release that introduces
//! upgrade contract 1. It does not install intermediate releases. The package
//! manager may replace several versions at once; this command then runs
//! the authenticated installer from that package. Store migration and
//! rollback have their own compatibility checks.
//!
//! Two trust rules shape this module. Discovery of staged media is
//! unprivileged on purpose (the Homebrew prefix is operator-writable) and
//! never reuses the installed-boundary probe, whose root-trust checks reject
//! those paths. Activation, by contrast, is only allowed after the boundary
//! it would replace is classified: absent, unverifiable, or at a release that
//! the staged package may replace. A downgrade or an unverifiable boundary
//! refuses before anything runs, and the same classification is re-validated
//! as root inside the authenticated lifecycle lock (`install::run`), so the
//! decision cannot be raced between this preflight and the elevated run.

use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::platform::{self, Host};
use crate::version_pair::{self, StagedProbe};

/// First on-disk contract that can jump to any later release.
///
/// Installers that write this value, and every later installer, apply the
/// schema-hop registry instead of requiring each intermediate release to be
/// installed. A config written before this field existed reads as 0.
pub const CONTRACT: u32 = 1;

/// Debian/Ubuntu installer copied by the package, kept off `PATH`.
pub const DEBIAN_INSTALLER: &str = "/usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec";

/// What `upgrade` should do after it has classified the current executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// This process is already the package copy. Run `install` here.
    ActivateHere,
    /// Replace this process with the package copy's `install`.
    Reexec(PathBuf),
}

/// The boundary `upgrade` would replace, classified from the protected config.
///
/// A missing config and an unreadable one are deliberately different states:
/// the first means there is nothing to upgrade (the explicit outcome is
/// "run install"), the second means the boundary exists but its release
/// cannot be verified, and activating over it would write without knowing
/// what is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Boundary {
    /// No installed config: nothing to upgrade yet.
    Absent,
    /// The config exists but its version stamp is missing or unreadable.
    Unverifiable,
    /// The boundary's recorded release.
    At(String),
}

/// Classify the boundary from the protected config, without executing the
/// installed broker: the stamp in the root-owned config is the honest record
/// (`install.rs` reads it the same way).
pub fn boundary_state(config_path: &Path) -> Boundary {
    let meta = match std::fs::symlink_metadata(config_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Boundary::Absent,
        Err(_) => return Boundary::Unverifiable,
    };
    if !meta.is_file() {
        return Boundary::Unverifiable;
    }
    let Ok(content) = std::fs::read_to_string(config_path) else {
        return Boundary::Unverifiable;
    };
    match crate::config::Config::parse(&content) {
        Ok(config) => match config.version {
            Some(version) if version_pair::is_older_release(&version, &version).is_some() => {
                Boundary::At(version)
            }
            // A config that parses but predates the version stamp: the
            // boundary exists and its release cannot be verified here.
            _ => Boundary::Unverifiable,
        },
        Err(_) => Boundary::Unverifiable,
    }
}

/// Pick the package copy that should activate the boundary, or refuse.
///
/// `candidates` are `(path, version)` pairs the caller probed through the
/// unprivileged staged-media path. The boundary is checked *before* any
/// activation is returned: absent and unverifiable boundaries refuse with
/// distinct messages, and a candidate (or this process itself, when it is the
/// media) older than the boundary refuses as a downgrade. Equal versions
/// still activate: a package upgrade that has not yet run `install` reports
/// the new version only after activation, and a same-version retry must be
/// idempotent.
pub fn choose(
    current_is_media: bool,
    self_version: &str,
    boundary: &Boundary,
    candidates: &[(PathBuf, String)],
) -> Result<Choice, String> {
    match boundary {
        Boundary::Absent => {
            return Err(
                "no boundary is installed yet, so there is nothing to upgrade. Run `install` \
                 from the package media to set one up; on macOS: \
                 \"$(brew --prefix)/opt/sudo-secretspec/libexec/sudo-secretspec install\"; \
                 on Debian or Ubuntu: sudo \
                 /usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec install"
                    .into(),
            );
        }
        Boundary::Unverifiable => {
            return Err(
                "cannot verify the release of the installed boundary; nothing was changed. \
                 Run `sudo-secretspec doctor` to inspect it, then install from the package media \
                 after reviewing its output"
                    .into(),
            );
        }
        Boundary::At(version) if version_pair::is_older_release(version, version).is_some() => {}
        Boundary::At(_) => return Err("cannot verify the release of the installed boundary".into()),
    }

    // Which release would activate: this process itself, when it is the
    // staged media, else the newest usable package copy.
    let activation: Option<(PathBuf, String)> = if current_is_media {
        Some((PathBuf::from("this media"), self_version.to_string()))
    } else {
        let mut best: Option<(PathBuf, String)> = None;
        let mut skipped_older = 0usize;
        for (path, version) in candidates {
            if version_pair::release_version(version).is_none() {
                continue;
            }
            if let Boundary::At(installed) = boundary {
                if version_pair::is_older_release(version, installed) == Some(true) {
                    skipped_older += 1;
                    continue;
                }
            }
            let replace = match &best {
                None => true,
                Some((_, current)) => {
                    version_pair::is_older_release(current, version) == Some(true)
                }
            };
            if replace {
                best = Some((path.clone(), version.clone()));
            }
        }
        if best.is_none() && skipped_older > 0 {
            return Err(
                "the staged package is older than the installed boundary; nothing was changed. \
                 Install the newer package, then run `sudo-secretspec upgrade`."
                    .into(),
            );
        }
        best
    };

    let Some((path, version)) = activation else {
        return Err(
            "no package copy of sudo-secretspec was found. Install or upgrade the package, then \
             retry `sudo-secretspec upgrade`. On macOS the copy is \
             $(brew --prefix)/opt/sudo-secretspec/libexec/sudo-secretspec. On Debian or Ubuntu \
             it is /usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec."
                .into(),
        );
    };
    if let Boundary::At(installed) = boundary {
        match version_pair::is_older_release(&version, installed) {
            Some(false) => {}
            Some(true) => {
                return Err(format!(
                    "refusing to downgrade the installed boundary from {installed} to {version}; \
                     the staged package is older than the installed boundary"
                ));
            }
            None => return Err("cannot compare the staged and installed releases".into()),
        }
    }
    if current_is_media {
        Ok(Choice::ActivateHere)
    } else {
        Ok(Choice::Reexec(path))
    }
}

/// Whether `current` is a package or tarball copy rather than the installed client.
///
/// The installed broker path is also under `libexec`, but lifecycle commands are
/// refused there before this runs. A tarball's `./libexec/sudo-secretspec` is
/// media even when it is not one of the package-manager candidates.
pub fn invoked_from_media(current: &Path, installed_client: &Path, candidates: &[PathBuf]) -> bool {
    if candidates
        .iter()
        .any(|candidate| same_file(current, candidate))
    {
        return true;
    }
    !same_file(current, installed_client)
        && current
            .file_name()
            .is_some_and(|name| name == "sudo-secretspec")
        && current
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "libexec")
}

fn same_file(left: &Path, right: &Path) -> bool {
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

/// Package copies this host can activate from, without running a package manager.
///
/// The macOS list covers both supported prefixes (`/opt/homebrew` on ARM64 and
/// `/usr/local` on Intel) through the normal opt-to-keg layout. The paths are
/// probed unprivileged by [`probed_candidates`]; they are never executed as
/// root (`version_pair::probe_staged_media` refuses that).
pub fn candidate_paths(host: Host) -> Vec<PathBuf> {
    match host {
        Host::NixOs => Vec::new(),
        Host::MacOs => crate::drift::media_candidates_for_host(host),
        Host::Linux => {
            let path = PathBuf::from(DEBIAN_INSTALLER);
            if path.is_file() {
                vec![path]
            } else {
                Vec::new()
            }
        }
    }
}

/// Probe each candidate through the unprivileged staged-media path.
///
/// Unusable media are skipped. An elevated attempt to probe aborts discovery.
pub fn probed_candidates(paths: &[PathBuf]) -> Result<Vec<(PathBuf, String)>, String> {
    let mut found = Vec::new();
    for path in paths {
        match version_pair::probe_staged_media(path) {
            StagedProbe::Version(version) => found.push((path.clone(), version)),
            StagedProbe::NotStaged => {}
            StagedProbe::Refused(message) => return Err(message),
        }
    }
    Ok(found)
}

/// Re-exec the package's upgrade command, or run its installer in this process.
///
/// `exec` does not return on success. The `Result` is the failure to classify
/// the boundary or the package (downgrade, unverifiable, absent), or the
/// failure to start that copy.
pub fn reexec_or_activate() -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("cannot resolve the running sudo-secretspec binary: {error}"))?;
    let installed_client = PathBuf::from(platform::client_path(platform::host()));
    let paths = candidate_paths(platform::host());
    let current_is_media = invoked_from_media(&current, &installed_client, &paths);
    let boundary = boundary_state(Path::new(platform::CONFIG_PATH));
    let candidates = if current_is_media {
        Vec::new()
    } else {
        if unsafe { libc::geteuid() } == 0 {
            return Err("run `sudo-secretspec upgrade` unprivileged to select staged media".into());
        }
        probed_candidates(&paths)?
    };
    match choose(
        current_is_media,
        version_pair::VERSION,
        &boundary,
        &candidates,
    )? {
        Choice::ActivateHere => Ok(()),
        Choice::Reexec(path) => {
            let error = Command::new(path).arg("upgrade").exec();
            Err(format!("cannot run the package installer: {error}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(path: &str, version: &str) -> (PathBuf, String) {
        (PathBuf::from(path), version.to_string())
    }

    fn at(version: &str) -> Boundary {
        Boundary::At(version.to_string())
    }

    #[test]
    fn the_package_copy_activates_itself() {
        assert_eq!(
            choose(true, version_pair::VERSION, &at("0.21.1-sudo.12"), &[]).unwrap(),
            Choice::ActivateHere
        );
    }

    #[test]
    fn a_jump_selects_the_newest_package_and_skips_an_older_keg() {
        let candidates = [
            pair(
                "/opt/homebrew/Cellar/sudo-secretspec/0.21.1-sudo.12/libexec/sudo-secretspec",
                "0.21.1-sudo.12",
            ),
            pair(
                "/opt/homebrew/opt/sudo-secretspec/libexec/sudo-secretspec",
                "0.21.1-sudo.17",
            ),
        ];
        assert_eq!(
            choose(
                false,
                version_pair::VERSION,
                &at("0.21.1-sudo.14"),
                &candidates
            )
            .unwrap(),
            Choice::Reexec(PathBuf::from(
                "/opt/homebrew/opt/sudo-secretspec/libexec/sudo-secretspec"
            ))
        );
    }

    #[test]
    fn self_media_older_than_the_boundary_refuses_before_activation() {
        // The media route previously returned ActivateHere before any
        // comparison: an old keg run after a newer activation would have
        // downgraded. Refusal comes first now.
        let error = choose(true, "0.21.1-sudo.14", &at("0.21.1-sudo.17"), &[]).unwrap_err();
        assert!(error.contains("refusing to downgrade"), "{error}");
        assert!(error.contains("0.21.1-sudo.14") && error.contains("0.21.1-sudo.17"));
    }

    #[test]
    fn self_media_newer_or_equal_activates() {
        assert_eq!(
            choose(true, "0.21.1-sudo.18", &at("0.21.1-sudo.17"), &[]).unwrap(),
            Choice::ActivateHere
        );
        assert_eq!(
            choose(true, "0.21.1-sudo.17", &at("0.21.1-sudo.17"), &[]).unwrap(),
            Choice::ActivateHere
        );
    }

    #[test]
    fn a_candidate_older_than_the_boundary_refuses() {
        let candidates = [pair("/opt/old", "0.21.1-sudo.12")];
        let error = choose(
            false,
            version_pair::VERSION,
            &at("0.21.1-sudo.16"),
            &candidates,
        )
        .unwrap_err();
        assert!(
            error.contains("older than the installed boundary"),
            "{error}"
        );
    }

    #[test]
    fn a_same_version_package_still_activates() {
        let candidates = [pair("/opt/same", "0.21.1-sudo.16")];
        assert!(matches!(
            choose(
                false,
                version_pair::VERSION,
                &at("0.21.1-sudo.16"),
                &candidates
            )
            .unwrap(),
            Choice::Reexec(_)
        ));
    }

    #[test]
    fn an_unknown_boundary_version_refuses_distinctly_from_an_absent_one() {
        let unknown = at("unknown");
        let candidates = [pair("/opt/staged", version_pair::VERSION)];
        for current_is_media in [false, true] {
            let error = choose(
                current_is_media,
                version_pair::VERSION,
                &unknown,
                &candidates,
            )
            .unwrap_err();
            assert!(error.contains("cannot verify the release"), "{error}");
        }

        let error = choose(true, version_pair::VERSION, &Boundary::Unverifiable, &[]).unwrap_err();
        assert!(error.contains("cannot verify the release"), "{error}");
        assert!(error.contains("doctor"));

        let error = choose(true, version_pair::VERSION, &Boundary::Absent, &[]).unwrap_err();
        assert!(error.contains("nothing to upgrade"), "{error}");
        assert!(error.contains("install"), "{error}");
        assert!(!error.contains("cannot verify"));
    }

    #[test]
    fn a_missing_package_names_the_command() {
        let error = choose(false, version_pair::VERSION, &at("0.21.1-sudo.12"), &[]).unwrap_err();
        assert!(error.contains("no package copy"), "{error}");
    }

    #[test]
    fn discovery_skips_unusable_media_and_filters_unknown_versions() {
        let candidates = [
            pair("/opt/broken", "untrusted input"),
            pair("/opt/good", "0.21.1-sudo.18"),
        ];
        // An unparseable candidate version is filtered by choose, keeping the
        // good one: unknown versions never silently permit a path.
        assert_eq!(
            choose(
                false,
                version_pair::VERSION,
                &at("0.21.1-sudo.14"),
                &candidates
            )
            .unwrap(),
            Choice::Reexec(PathBuf::from("/opt/good"))
        );
    }
}
