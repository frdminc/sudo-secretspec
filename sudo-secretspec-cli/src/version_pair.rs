//! Release compatibility checks for the two installed companion executables.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::platform;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CLIENT_VERSION_OPTION: &str = "--client-version";

/// Report only a release identifier, never arbitrary bytes from a process or argv.
pub(crate) fn release_version(value: &str) -> Option<&str> {
    fn decimal(part: &str) -> bool {
        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
    }
    if value == VERSION {
        return Some(value);
    }
    if value.len() > 64 {
        return None;
    }
    let (base, suffix) = value
        .split_once('-')
        .map_or((value, None), |(base, suffix)| (base, Some(suffix)));
    let mut parts = base.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if ![major, minor, patch].into_iter().all(decimal) {
        return None;
    }
    if let Some(suffix) = suffix {
        let serial = suffix
            .strip_prefix("sudo.")
            .or_else(|| suffix.strip_prefix("djbclark."))?;
        if !decimal(serial) {
            return None;
        }
    }
    Some(value)
}

fn parse_version(stdout: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(stdout).ok()?.strip_suffix('\n')?;
    release_version(line.strip_prefix("sudo-secretspec ")?).map(str::to_owned)
}

/// Only execute a fixed, root-protected installed binary for a version query.
/// No configuration, credential provider, sudo rule, or vault is used by
/// the binary's Clap `--version` path.
pub fn installed_version(path: &Path) -> Option<String> {
    crate::config::protect_shared_path(path).ok()?;
    let out = Command::new(path)
        .env_clear()
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then_some(())?;
    parse_version(&out.stdout)
}

/// What probing one staged-media candidate found.
#[derive(Debug, PartialEq, Eq)]
pub enum StagedProbe {
    /// The binary announced a release version.
    Version(String),
    /// The path is not usable staged media (missing, not executable, or its
    /// output is not one strict release line). Discovery skips these.
    NotStaged,
    /// Refused outright, before executing anything: running this candidate
    /// would cross a trust line.
    Refused(String),
}

/// Unprivileged discovery probe for staged package media.
///
/// Deliberately distinct from [`installed_version`]: that one verifies the
/// *installed* boundary and demands a root-protected path
/// (`config::protect_shared_path` rejects the Homebrew opt-to-keg symlink and
/// its operator-owned prefixes), so it can never discover staged media. This
/// probe mirrors the doctor's staged-media model (`main.rs`
/// `probe_available_build`): run the candidate's `--version` as the caller —
/// the Homebrew prefix is routinely operator-writable, so this is a binary
/// the *operator* may execute — and parse one strict release line through
/// [`parse_version`], not a loose last word.
///
/// An elevated process never probes an unpinned staged path. The
/// authenticated installer is invoked from the media selected by the caller.
pub fn probe_staged_media(path: &Path) -> StagedProbe {
    if unsafe { libc::geteuid() } == 0 {
        return StagedProbe::Refused(
            "cannot probe staged media as root; run `sudo-secretspec upgrade` unprivileged".into(),
        );
    }
    let Ok(out) = Command::new(path)
        .env_clear()
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return StagedProbe::NotStaged;
    };
    if !out.status.success() {
        return StagedProbe::NotStaged;
    }
    match parse_version(&out.stdout) {
        Some(version) => StagedProbe::Version(version),
        None => StagedProbe::NotStaged,
    }
}

pub fn installed_client_version() -> Option<String> {
    installed_version(Path::new(platform::client_path(platform::host())))
}

pub fn installed_broker_version() -> Option<String> {
    installed_version(Path::new(platform::BROKER_PATH))
}

pub fn mismatch(client: Option<&str>, broker: Option<&str>) -> Option<String> {
    let client = client.and_then(release_version);
    let broker = broker.and_then(release_version);
    match (client, broker) {
        (Some(client), Some(broker)) if client == broker => None,
        (Some(client), Some(broker)) => Some(format!(
            "client version {client} and broker version {broker} differ; run `sudo-secretspec upgrade` so both halves come from the same release"
        )),
        _ => Some(format!(
            "cannot verify client version {} and broker version {}; run `sudo-secretspec upgrade` so both halves come from the same release",
            client.unwrap_or("unavailable"),
            broker.unwrap_or("unavailable"),
        )),
    }
}

pub fn request_version_arguments() -> [&'static str; 2] {
    [CLIENT_VERSION_OPTION, VERSION]
}

/// Order two release ids. `None` when either id is not a release this crate records.
///
/// The `sudo` lineage sorts after `djbclark` at the same upstream base, because
/// that is the rename this fork shipped. A higher upstream base always wins.
pub fn is_older_release(left: &str, right: &str) -> Option<bool> {
    Some(release_rank(left)? < release_rank(right)?)
}

fn release_rank(value: &str) -> Option<(u32, u32, u32, u8, u32)> {
    let value = release_version(value)?;
    let (base, suffix) = value
        .split_once('-')
        .map_or((value, None), |(base, suffix)| (base, Some(suffix)));
    let mut parts = base.split('.');
    let (major, minor, patch) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if parts.next().is_some() {
        return None;
    }
    let (family, serial) = match suffix {
        None => (0, 0),
        Some(suffix) => {
            let (family, serial) = if let Some(serial) = suffix.strip_prefix("sudo.") {
                (2, serial)
            } else if let Some(serial) = suffix.strip_prefix("djbclark.") {
                (1, serial)
            } else {
                return None;
            };
            (family, serial.parse().ok()?)
        }
    };
    Some((major, minor, patch, family, serial))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_probe_requires_a_single_known_release_line() {
        assert_eq!(
            parse_version(b"sudo-secretspec 0.21.1-sudo.13\n").as_deref(),
            Some("0.21.1-sudo.13")
        );
        for invalid in [
            &b""[..],
            b"another-program 0.21.1-sudo.13\n",
            b"sudo-secretspec 0.21.1-sudo.13\nextra data\n",
            b"sudo-secretspec 0.21.1-private\n",
        ] {
            assert_eq!(parse_version(invalid), None);
        }
        assert_eq!(
            release_version("0.19.1-djbclark.3"),
            Some("0.19.1-djbclark.3")
        );
    }

    #[test]
    fn an_unavailable_version_never_matches_and_is_not_echoed() {
        assert!(mismatch(Some(VERSION), Some(VERSION)).is_none());
        let message = mismatch(Some("untrusted input"), Some(VERSION)).unwrap();
        assert!(message.contains("client version unavailable"));
        assert!(message.contains(VERSION));
        assert!(!message.contains("untrusted input"));
        assert!(message.contains("sudo-secretspec upgrade"));
    }

    #[test]
    fn a_later_release_is_not_older_and_a_skipped_serial_still_orders() {
        assert_eq!(
            is_older_release("0.21.1-sudo.12", "0.21.1-sudo.17"),
            Some(true)
        );
        assert_eq!(
            is_older_release("0.21.1-sudo.17", "0.21.1-sudo.12"),
            Some(false)
        );
        assert_eq!(
            is_older_release("0.19.1-djbclark.30", "0.21.1-sudo.1"),
            Some(true)
        );
        assert_eq!(is_older_release("0.21.1-sudo.16", "not-a-release"), None);
    }

    #[test]
    fn staged_media_is_probed_unprivileged_while_the_installed_probe_stays_strict() {
        // The wiring this test pins: the same file must be discoverable by the
        // staged-media probe and invisible to the installed-boundary probe,
        // whose root-trust checks (protect_shared_path) reject an operator
        // owned temp path. Finding them interchangeable is how staged media
        // stops being selectable.
        let tmp = tempfile::tempdir().unwrap();
        let fixture = tmp.path().join("libexec");
        std::fs::create_dir_all(&fixture).unwrap();
        let fixture = fixture.join("sudo-secretspec");
        std::fs::write(&fixture, "#!/bin/sh\necho sudo-secretspec 9.9.9-sudo.1\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o755)).unwrap();

        if unsafe { libc::geteuid() } == 0 {
            assert!(matches!(
                probe_staged_media(&fixture),
                StagedProbe::Refused(_)
            ));
            return;
        }
        assert_eq!(
            probe_staged_media(&fixture),
            StagedProbe::Version("9.9.9-sudo.1".into())
        );
        // The strict installed probe refuses the same file.
        assert_eq!(installed_version(&fixture), None);

        // Output that is not one release line is not staged media.
        let garbage = tmp.path().join("garbage");
        std::fs::write(&garbage, "#!/bin/sh\necho not-a-version\n").unwrap();
        std::fs::set_permissions(&garbage, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(probe_staged_media(&garbage), StagedProbe::NotStaged);

        // A missing path is not staged media either.
        assert_eq!(
            probe_staged_media(&tmp.path().join("absent")),
            StagedProbe::NotStaged
        );
    }
}
