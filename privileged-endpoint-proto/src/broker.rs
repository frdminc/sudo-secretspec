//! Read one value through the installed public client and its audited sudo path.

use base64::{Engine, engine::general_purpose::STANDARD};
use secretspec_ipc::error::{ErrorKind, RpcError};
use secretspec_ipc::provider::ProvidedSecret;
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::Zeroizing;

/// Maximum accepted value length, excluding the one-byte machine status.
const MAX_VALUE_BYTES: usize = 64 * 1024;

/// Names that may be passed as `argv` to the client.
///
/// Upstream bounds a convention address component at 4096 bytes and nothing
/// else (`Address::validate`), so a caller may legitimately
/// send `--help`, `-n`, or an empty string as the key. None of that reaches a
/// shell -- `Command::arg` does not go through one -- but it *is* parsed by the
/// client's own `clap`, which would silently turn a read into a different
/// operation. This guard is what stops that, and it is load-bearing.
pub fn is_safe_name(name: &str) -> bool {
    let mut characters = name.chars();
    matches!(characters.next(), Some('A'..='Z' | 'a'..='z' | '_'))
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
        && name.len() <= 256
}

/// Read bounded stdout before waiting for the child. A failed child can never
/// report a missing value, even if it wrote the missing marker before exiting.
pub async fn get(
    client: &Path,
    pool: &str,
    name: &str,
    reason: &str,
) -> Result<Option<ProvidedSecret>, RpcError> {
    let unavailable = |_| RpcError::new(ErrorKind::Unavailable);
    let mut child = Command::new(client)
        .args(["--pool", pool, "get", name, "--machine"])
        .arg(format!("--reason={reason}"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(unavailable)?;

    let stdout = child.stdout.as_mut().expect("piped child stdout");
    // Preallocate the status and value plus one byte to detect overflow. The
    // buffer is wiped on every exit, including overflow and cancellation.
    let mut frame = Zeroizing::new(vec![0; MAX_VALUE_BYTES + 2]);
    let mut length = 0;
    while length < frame.len() {
        let count = stdout
            .read(&mut frame[length..])
            .await
            .map_err(unavailable)?;
        if count == 0 {
            break;
        }
        length += count;
    }
    if length == frame.len() {
        return Err(RpcError::new(ErrorKind::MessageTooLarge));
    }
    if !child.wait().await.map_err(unavailable)?.success() {
        return Err(RpcError::new(ErrorKind::OperationFailed));
    }

    match &frame[..length] {
        [b'M'] => Ok(None),
        [b'V', value @ ..] => Ok(Some(ProvidedSecret::new(STANDARD.encode(value), None))),
        _ => Err(RpcError::new(ErrorKind::OperationFailed)),
    }
}

#[cfg(test)]
mod tests {
    use super::is_safe_name;

    #[cfg(unix)]
    #[tokio::test]
    async fn machine_reads_require_success_and_preserve_bytes() {
        use super::{MAX_VALUE_BYTES, get};
        use base64::{Engine, engine::general_purpose::STANDARD};
        use secretspec_ipc::error::ErrorKind;
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::tempdir().unwrap();
        let client = tempdir.path().join("test-client");
        std::fs::write(
            &client,
            r#"#!/bin/sh
[ "$1" = --pool ] && [ "$2" = test-pool ] && [ "$3" = get ] &&
[ "$5" = --machine ] && [ "$6" = "--reason=--audit text" ] &&
[ "$#" -eq 6 ] || exit 2
case "$4" in
  PRESENT) printf 'Vfirst\r\nsecond\000\n\n';;
  EMPTY) printf 'V';;
  MISSING) printf 'M';;
  DENIED) printf 'M'; exit 1;;
  MALFORMED) printf 'Mextra';;
  INVALID_UTF8) printf 'V\377';;
  AT_LIMIT) printf 'V'; head -c 65536 /dev/zero;;
  TOO_LARGE) printf 'V'; head -c 65537 /dev/zero;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o700)).unwrap();

        let read = |key| get(&client, "test-pool", key, "--audit text");
        let present = read("PRESENT").await.unwrap().unwrap();
        assert_eq!(
            STANDARD.decode(present.value()).unwrap(),
            b"first\r\nsecond\0\n\n"
        );
        let binary = read("INVALID_UTF8").await.unwrap().unwrap();
        assert_eq!(STANDARD.decode(binary.value()).unwrap(), [0xff]);
        assert_eq!(read("EMPTY").await.unwrap().unwrap().value(), "");
        assert!(read("MISSING").await.unwrap().is_none());
        for key in ["DENIED", "MALFORMED"] {
            assert_eq!(
                read(key).await.unwrap_err().data.kind,
                ErrorKind::OperationFailed
            );
        }
        assert_eq!(
            STANDARD
                .decode(read("AT_LIMIT").await.unwrap().unwrap().value())
                .unwrap()
                .len(),
            MAX_VALUE_BYTES
        );
        assert_eq!(
            read("TOO_LARGE").await.unwrap_err().data.kind,
            ErrorKind::MessageTooLarge
        );
    }

    #[test]
    fn the_name_guard_rejects_what_clap_would_reinterpret() {
        for name in ["--help", "-n", "--reason", "", "a b", "a/b", "a-b", "1abc"] {
            assert!(!is_safe_name(name), "{name} should have been rejected");
        }
    }

    #[test]
    fn the_name_guard_accepts_ordinary_declared_names() {
        for name in ["DATABASE_URL", "_private", "a", "GITHUB_TOKEN_2"] {
            assert!(is_safe_name(name), "{name} should have been accepted");
        }
    }

    #[test]
    fn the_name_guard_bounds_length() {
        assert!(is_safe_name(&"A".repeat(256)));
        assert!(!is_safe_name(&"A".repeat(257)));
    }
}
