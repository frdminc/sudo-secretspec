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
            "client version {client} and broker version {broker} differ; install both halves from the same release"
        )),
        _ => Some(format!(
            "cannot verify client version {} and broker version {}; install both halves from the same release",
            client.unwrap_or("unavailable"),
            broker.unwrap_or("unavailable"),
        )),
    }
}

pub fn request_version_arguments() -> [&'static str; 2] {
    [CLIENT_VERSION_OPTION, VERSION]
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
    }
}
