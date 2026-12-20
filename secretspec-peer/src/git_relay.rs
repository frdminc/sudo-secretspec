//! `git:` relay transport via the system `git` binary (never libgit2).
//!
//! Layout inside the repository matches `dir:`: `ops/<prefix>/<op_id>.op`.
//! Relays never receive `replica.db`.

use crate::error::{Error, Result};
use crate::relay::{export_ops_to_dir, list_op_files, read_op_file};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Parse `git:<url-or-path>` into the URL/path portion.
///
/// Rejects bare `git://` and `git:git://` daemon URLs, empty targets, leading
/// `-` option injection (including on URL/SCP `user`, `host`, or `path`),
/// control characters, `<transport>::` remote-helper syntax, disallowed URL
/// schemes (allowing only `https://`, `http://`, `ssh://`, `file://`, absolute
/// local paths, or safe `[user@]host:path` SCP remotes), and shell
/// command/quote injection characters.
pub fn parse_git_relay(uri: &str) -> Result<&str> {
    if is_git_daemon_url(uri) {
        return Err(Error::msg(
            "unsupported git:// scheme; use git:<url-or-path> or a bare git@<host>:<path>, ssh://, https://, or http:// remote",
        ));
    }
    let remote = uri
        .strip_prefix("git:")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("git relay URI must look like git:<url-or-path>"))?;
    validate_git_remote(remote)
}

fn is_git_daemon_url(s: &str) -> bool {
    s.len() >= 6 && s[..6].eq_ignore_ascii_case("git://")
}

pub(crate) fn validate_git_remote(remote: &str) -> Result<&str> {
    if remote.is_empty() {
        return Err(Error::msg("git relay URI must look like git:<url-or-path>"));
    }
    if remote.starts_with('-') {
        return Err(Error::msg("git relay remote must not start with '-'"));
    }
    if remote.chars().any(char::is_control) {
        return Err(Error::msg(
            "git relay remote must not contain control characters",
        ));
    }
    if is_git_daemon_url(remote) {
        return Err(Error::msg(
            "unsupported git:// scheme; use ssh://, https://, http://, file://, an absolute path, or [user@]host:path",
        ));
    }
    if has_remote_helper_prefix(remote) {
        return Err(Error::msg(
            "git relay remote must not use '<helper>::' remote-helper syntax",
        ));
    }
    if remote
        .chars()
        .any(|c| matches!(c, '`' | '$' | ';' | '|' | '<' | '>' | '\\' | '\'' | '"'))
    {
        return Err(Error::msg(
            "git relay remote must not contain shell metacharacters",
        ));
    }
    validate_explicit_remote_shape(remote)?;
    Ok(remote)
}

fn has_remote_helper_prefix(s: &str) -> bool {
    let Some((prefix, _)) = s.split_once("::") else {
        return false;
    };
    !prefix.is_empty()
        && prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_'))
}

fn validate_explicit_remote_shape(remote: &str) -> Result<()> {
    if remote.starts_with('/') {
        return Ok(());
    }
    if let Some(rest) = remote.strip_prefix("file://") {
        let local_path = if rest.starts_with('/') {
            Some(rest)
        } else {
            rest.strip_prefix("localhost")
                .filter(|p| p.starts_with('/'))
        };
        let Some(path) = local_path else {
            return Err(Error::msg(
                "git file:// relay URI must use an absolute local path (file:///...)",
            ));
        };
        if path.trim_start_matches('/').is_empty() {
            return Err(Error::msg(
                "git file:// relay URI must include a non-root local path",
            ));
        }
        return Ok(());
    }
    if let Some(rest) = remote.strip_prefix("ssh://") {
        return validate_explicit_network_url(rest);
    }
    if let Some(rest) = remote
        .strip_prefix("https://")
        .or_else(|| remote.strip_prefix("http://"))
    {
        return validate_explicit_network_url(rest);
    }
    if remote.contains("://") {
        return Err(Error::msg(
            "unsupported git relay scheme; allowed schemes are https://, http://, ssh://, and file://",
        ));
    }
    validate_explicit_scp_remote(remote)
}

fn validate_explicit_network_url(rest: &str) -> Result<()> {
    if rest.chars().any(char::is_whitespace) {
        return Err(Error::msg("git relay URL must not contain whitespace"));
    }
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(Error::msg("git relay URL must include a repository path"));
    };
    if authority.is_empty() {
        return Err(Error::msg("git relay URL must include a host"));
    }
    validate_non_option_path(path)?;

    let host_port = if let Some((user, hp)) = authority.split_once('@') {
        if hp.contains('@') {
            return Err(Error::msg("git relay URL authority contains multiple '@'"));
        }
        validate_explicit_user(user)?;
        hp
    } else {
        authority
    };

    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6, after_close)) = after_open.split_once(']') else {
            return Err(Error::msg("git relay URL has an unclosed IPv6 literal"));
        };
        validate_ipv6_host(ipv6)?;
        if let Some(port) = after_close.strip_prefix(':') {
            validate_port(port)?;
        } else if !after_close.is_empty() {
            return Err(Error::msg(
                "git relay URL has unexpected characters after IPv6 host",
            ));
        }
        return Ok(());
    }

    if host_port.contains('[') || host_port.contains(']') {
        return Err(Error::msg(
            "git relay URL host contains unexpected brackets",
        ));
    }
    let (host, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(port) = port_opt {
        validate_port(port)?;
    }
    validate_explicit_host(host)
}

fn validate_explicit_scp_remote(remote: &str) -> Result<()> {
    if remote.chars().any(char::is_whitespace) {
        return Err(Error::msg(
            "git SCP relay remote must not contain whitespace",
        ));
    }
    if let Some(after_open) = remote.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return Err(Error::msg(
                "git SCP relay remote has an unclosed IPv6 literal",
            ));
        };
        validate_ipv6_host(ipv6)?;
        let Some(path) = rest.strip_prefix(':') else {
            return Err(Error::msg(
                "git SCP relay remote must look like [user@]host:path",
            ));
        };
        return validate_scp_path(path);
    }
    if let Some((cand_user, after_at)) = remote.split_once('@')
        && !cand_user.contains(':')
        && !cand_user.contains('/')
        && let Some(after_open) = after_at.strip_prefix('[')
    {
        validate_explicit_user(cand_user)?;
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return Err(Error::msg(
                "git SCP relay remote has an unclosed IPv6 literal",
            ));
        };
        validate_ipv6_host(ipv6)?;
        let Some(path) = rest.strip_prefix(':') else {
            return Err(Error::msg(
                "git SCP relay remote must look like [user@]host:path",
            ));
        };
        return validate_scp_path(path);
    }

    let Some((authority, path)) = remote.split_once(':') else {
        return Err(Error::msg(
            "git relay remote must be an allowed URL, absolute path, or [user@]host:path",
        ));
    };
    if authority.contains('/') {
        return Err(Error::msg(
            "git relay local path must be absolute (start with '/')",
        ));
    }
    if let Some((user, host)) = authority.split_once('@') {
        if host.contains('@') {
            return Err(Error::msg(
                "git SCP relay remote authority contains multiple '@'",
            ));
        }
        validate_explicit_user(user)?;
        validate_explicit_host(host)?;
    } else {
        if matches!(
            authority.to_ascii_lowercase().as_str(),
            "git" | "http" | "https" | "ssh" | "file" | "ftp" | "ftps" | "iroh" | "dir"
        ) {
            return Err(Error::msg(
                "unsupported git relay scheme; allowed schemes are https://, http://, ssh://, and file://",
            ));
        }
        validate_explicit_host(authority)?;
    }
    validate_scp_path(path)
}

fn validate_explicit_user(user: &str) -> Result<()> {
    if user.is_empty() {
        return Err(Error::msg("git relay username must not be empty"));
    }
    if user.starts_with('-') {
        return Err(Error::msg("git relay username must not start with '-'"));
    }
    if !user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err(Error::msg("git relay username contains invalid characters"));
    }
    Ok(())
}

fn validate_explicit_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(Error::msg("git relay host must not be empty"));
    }
    if host.starts_with('-') {
        return Err(Error::msg("git relay host must not start with '-'"));
    }
    if host == "." || host.contains("..") {
        return Err(Error::msg("git relay host is invalid"));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(Error::msg("git relay host contains invalid characters"));
    }
    Ok(())
}

fn validate_ipv6_host(ipv6: &str) -> Result<()> {
    if ipv6.is_empty()
        || ipv6.starts_with('-')
        || !ipv6.contains(':')
        || !ipv6
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
    {
        return Err(Error::msg("git relay IPv6 host literal is invalid"));
    }
    Ok(())
}

fn validate_port(port: &str) -> Result<()> {
    if port.is_empty()
        || port.starts_with('0')
        || !port.chars().all(|c| c.is_ascii_digit())
        || port.parse::<u16>().map(|p| p == 0).unwrap_or(true)
    {
        return Err(Error::msg("git relay URL has an invalid port"));
    }
    Ok(())
}

fn validate_non_option_path(path: &str) -> Result<()> {
    let trimmed = path.trim_start_matches('/');
    if path.is_empty() || trimmed.is_empty() {
        return Err(Error::msg("git relay path must not be empty"));
    }
    if path.starts_with('-') || trimmed.starts_with('-') {
        return Err(Error::msg("git relay path must not start with '-'"));
    }
    Ok(())
}

fn validate_scp_path(path: &str) -> Result<()> {
    if path.starts_with(':') || path.starts_with("//") {
        return Err(Error::msg("unsupported git relay remote syntax"));
    }
    validate_non_option_path(path)
}

/// Git variables that must not leak from the caller into relay subprocesses.
const CLEARED_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
];

fn git_command() -> Command {
    let mut cmd = Command::new("git");
    for key in CLEARED_GIT_ENV {
        cmd.env_remove(key);
    }
    // Also drop any unexpected GIT_* that could redirect the repo, except the
    // ones we set intentionally below.
    let inherited: Vec<OsString> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let key = k.to_string_lossy();
            if key.starts_with("GIT_")
                && key != "GIT_TERMINAL_PROMPT"
                && key != "GIT_ALLOW_PROTOCOL"
                && key != "GIT_SSH_COMMAND"
                && !CLEARED_GIT_ENV.iter().any(|c| *c == key)
            {
                Some(k)
            } else {
                None
            }
        })
        .collect();
    for key in inherited {
        cmd.env_remove(key);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_ALLOW_PROTOCOL", "file:ssh:https:http");
    cmd.env(
        "GIT_SSH_COMMAND",
        "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
    );
    cmd
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<String> {
    let mut cmd = git_command();
    // Prefer `git -C <cwd>` so GIT_DIR inheritance cannot retarget the process.
    cmd.arg("-C").arg(cwd).args(args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| Error::msg(format!("failed to spawn git: {e}")))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(Error::msg(format!(
            "git {} failed: {}",
            args.join(" "),
            err.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn abort_rebase_if_needed(work: &Path) {
    let _ = run_git(work, &["rebase", "--abort"]);
}

/// Ensure `work` is a git checkout of `remote` (clone or fetch+rebase).
pub fn prepare_worktree(remote: &str, work: &Path) -> Result<()> {
    let remote = validate_git_remote(remote)?;
    if work.join(".git").exists() || work.join(".git").is_file() {
        run_git(work, &["remote", "set-url", "--", "origin", remote])?;
        run_git(work, &["fetch", "--prune", "origin"])?;
        let head = run_git(work, &["symbolic-ref", "-q", "--short", "HEAD"])
            .unwrap_or_else(|_| "main".into());
        let upstream = format!("origin/{head}");
        if run_git(work, &["rev-parse", "--verify", &upstream]).is_ok() {
            if let Err(e) = run_git(work, &["rebase", &upstream]) {
                abort_rebase_if_needed(work);
                return Err(Error::msg(format!(
                    "git rebase onto {upstream} failed (aborted): {e}"
                )));
            }
        }
        return Ok(());
    }
    if let Some(parent) = work.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut cmd = git_command();
    cmd.args(["clone", "--quiet", "--", remote]).arg(work);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .map_err(|e| Error::msg(format!("failed to spawn git clone: {e}")))?;
    if !output.status.success() {
        // Empty remote may not exist yet: init a local repo and set origin.
        if work.exists() {
            let _ = std::fs::remove_dir_all(work);
        }
        std::fs::create_dir_all(work)?;
        run_git(work, &["init", "-b", "main"])?;
        run_git(work, &["remote", "add", "--", "origin", remote])?;
    }
    Ok(())
}

/// Pull op files from a prepared git worktree into the caller's known set.
pub fn pull_ops(work: &Path, known: &HashSet<String>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for (op_id, path) in list_op_files(work)? {
        if known.contains(&op_id) {
            continue;
        }
        out.push((op_id, read_op_file(&path)?));
    }
    Ok(out)
}

/// Publish missing ops into the worktree and push to origin.
///
/// Always attempts to push even when no new files were written, so a previous
/// commit that failed to push is retried. Push failures are returned as `Err`.
pub fn push_ops<'a>(
    work: &Path,
    ops: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<usize> {
    let written = export_ops_to_dir(work, ops)?;
    if work.join("replica.db").exists() {
        return Err(Error::msg(
            "refusing to push: replica.db present in git relay worktree",
        ));
    }
    if written > 0 || !run_git(work, &["status", "--porcelain"])?.is_empty() {
        run_git(work, &["add", "ops"])?;
        let status = run_git(work, &["status", "--porcelain"])?;
        if !status.is_empty() {
            run_git(
                work,
                &[
                    "-c",
                    "user.name=secretspec-peer",
                    "-c",
                    "user.email=secretspec-peer@localhost",
                    "commit",
                    "-m",
                    "secretspec-peer: publish ops",
                ],
            )?;
        }
    }
    // Always try to publish any local commits (including prior failed pushes).
    let unpushed = unpushed_commit_count(work)?;
    if unpushed > 0 || written > 0 {
        run_git(work, &["push", "-u", "origin", "HEAD"])?;
    }
    Ok(written)
}

/// Number of local commits not present on `origin/<branch>` (0 if no upstream).
pub fn unpushed_commit_count(work: &Path) -> Result<usize> {
    let head = match run_git(work, &["symbolic-ref", "-q", "--short", "HEAD"]) {
        Ok(h) => h,
        Err(_) => return Ok(0),
    };
    let upstream = format!("origin/{head}");
    if run_git(work, &["rev-parse", "--verify", &upstream]).is_err() {
        // No upstream yet: count local commits if any.
        return match run_git(work, &["rev-list", "--count", "HEAD"]) {
            Ok(s) => Ok(s.parse().unwrap_or(0)),
            Err(_) => Ok(0),
        };
    }
    let range = format!("{upstream}..HEAD");
    let out = run_git(work, &["rev-list", "--count", &range])?;
    Ok(out.parse().unwrap_or(0))
}

/// Stage/commit/push arbitrary paths already written into the worktree.
pub fn commit_and_push(work: &Path, paths: &[&str], message: &str) -> Result<()> {
    let mut args = vec!["add"];
    args.extend_from_slice(paths);
    run_git(work, &args)?;
    let status = run_git(work, &["status", "--porcelain"])?;
    if !status.is_empty() {
        run_git(
            work,
            &[
                "-c",
                "user.name=secretspec-peer",
                "-c",
                "user.email=secretspec-peer@localhost",
                "commit",
                "-m",
                message,
            ],
        )?;
    }
    run_git(work, &["push", "-u", "origin", "HEAD"])?;
    Ok(())
}

pub fn default_worktree(store_id: &str) -> Result<PathBuf> {
    Ok(crate::paths::store_dir(store_id)?.join("git-relay"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cleared_env_removes_git_dir() {
        let dir = tempdir().unwrap();
        // Safety: scoped to this test process; restored by Drop of temp env if any.
        unsafe {
            std::env::set_var("GIT_DIR", "/tmp/should-not-be-used");
        }
        run_git(dir.path(), &["init", "-b", "main"]).unwrap();
        assert!(dir.path().join(".git").exists());
        unsafe {
            std::env::remove_var("GIT_DIR");
        }
    }

    #[test]
    fn parse_git_relay_validates_explicit_remotes() {
        assert_eq!(
            parse_git_relay("git:git@github.com:org/repo.git").unwrap(),
            "git@github.com:org/repo.git"
        );
        assert_eq!(
            parse_git_relay("git:/path/to/local/clone").unwrap(),
            "/path/to/local/clone"
        );
        assert_eq!(
            parse_git_relay("git:ssh://[::1]:2222/org/repo.git").unwrap(),
            "ssh://[::1]:2222/org/repo.git"
        );
        assert_eq!(
            parse_git_relay("git:file:///tmp/repo.git").unwrap(),
            "file:///tmp/repo.git"
        );
        assert_eq!(
            parse_git_relay("git:git@github.com:org/repo::name.git").unwrap(),
            "git@github.com:org/repo::name.git"
        );

        for bad in [
            "git:",
            "git://github.com/org/repo.git",
            "git:git://github.com/org/repo.git",
            "git:GIT://github.com/org/repo.git",
            "git:-u/bin/sh",
            "git:--upload-pack=sh",
            "git:ext::sh -c id",
            "git:EXT::sh -c id",
            "git:fd::3",
            "git:my_helper::arg",
            "git:_helper::arg",
            "git:9p::addr",
            "git:my-helper.v1+2::addr",
            "git:hg://example.com/repo",
            "git:ftp://example.com/repo.git",
            "git:custom+v1://example.com/repo",
            "git:HTTPS://github.com/org/repo.git",
            "git:iroh:abc123",
            "git:file:/tmp/repo.git",
            "git:file://",
            "git:file:///",
            "git:file://attacker.example/share/repo.git",
            "git:relative/local/repo.git",
            "git:./repo.git",
            "git:../repo.git",
            "git:ssh://-oProxyCommand=id/org/repo.git",
            "git:ssh://-oProxyCommand=id@github.com/org/repo.git",
            "git:ssh://git@-oProxyCommand=id/org/repo.git",
            "git:ssh://git@github.com/-oProxyCommand=id",
            "git:ssh://git@github.com//-oProxyCommand=id",
            "git:https://-oProxyCommand=id/org/repo.git",
            "git:https://github.com/-oProxyCommand=id",
            "git:alice@-oProxyCommand=id:org/repo.git",
            "git:-oProxyCommand=id@github.com:org/repo.git",
            "git:alice@github.com:-oProxyCommand=id",
            "git:alice@github.com:/-oProxyCommand=id",
            "git:git@github.com:org/repo.git\nfoo",
            "git:git@github.com:org/repo.git\rfoo",
            "git:git@github.com:org/repo.git\tfoo",
            "git:git@github.com:org/repo.git\0",
            "git:git@github.com:org/repo.git\x1b[31m",
            "git:git@github.com:org/repo.git\x7f",
            "git:git@github.com:org/repo.git;id",
            "git:git@github.com:org/$(id).git",
            "git:git@github.com:org/`id`.git",
            "git:https://github.com/org/repo.git|cat",
        ] {
            assert!(
                parse_git_relay(bad).is_err(),
                "expected parse_git_relay to reject {bad:?}"
            );
        }
    }

    #[test]
    fn git_command_pins_git_allow_protocol() {
        // Safety: scoped to this unit test; git_command() must override any inherited value.
        unsafe {
            std::env::set_var("GIT_ALLOW_PROTOCOL", "ext:file");
        }
        let cmd = git_command();
        unsafe {
            std::env::remove_var("GIT_ALLOW_PROTOCOL");
        }
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert_eq!(
            envs.get("GIT_ALLOW_PROTOCOL").map(String::as_str),
            Some("file:ssh:https:http")
        );
    }

    #[test]
    fn prepare_worktree_rejects_unsafe_remote_before_spawning_git() {
        let dir = tempdir().unwrap();
        let work = dir.path().join("worktree");
        for bad in [
            "--upload-pack=sh",
            "-u/bin/sh",
            "ext::sh -c id",
            "my_helper::arg",
            "hg://example.com/repo",
            "git://github.com/org/repo.git",
            "ssh://-oProxyCommand=id/org/repo.git",
            "alice@-oProxyCommand=id:org/repo.git",
            "git@github.com:org/repo.git\nfoo",
            "git@github.com:org/repo.git;id",
        ] {
            assert!(
                prepare_worktree(bad, &work).is_err(),
                "expected prepare_worktree to reject {bad:?}"
            );
            assert!(!work.exists(), "worktree must not be created for {bad:?}");
        }
    }

    #[test]
    fn prepare_worktree_handles_remote_add_and_set_url_with_double_dash() {
        let dir = tempdir().unwrap();
        let missing_remote = dir.path().join("nonexistent-bare.git");
        let work = dir.path().join("worktree");

        // Non-existent local bare repo triggers `git init` + `git remote add -- origin <remote>`.
        prepare_worktree(missing_remote.to_str().unwrap(), &work).unwrap();
        assert_eq!(
            run_git(&work, &["remote", "get-url", "origin"]).unwrap(),
            missing_remote.to_str().unwrap()
        );

        // Now initialize an actual bare repo and exercise `git remote set-url -- origin <remote>`.
        let real_bare = dir.path().join("real-bare.git");
        std::fs::create_dir_all(&real_bare).unwrap();
        run_git(&real_bare, &["init", "--bare", "-b", "main"]).unwrap();
        prepare_worktree(real_bare.to_str().unwrap(), &work).unwrap();
        assert_eq!(
            run_git(&work, &["remote", "get-url", "origin"]).unwrap(),
            real_bare.to_str().unwrap()
        );
    }
}
