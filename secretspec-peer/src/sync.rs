//! Pull/push against `dir:` and `git:` relays (ops only; never the SQLite replica).

use crate::error::{Error, Result};
use crate::git_relay::{self, parse_git_relay};
use crate::relay::{export_ops_to_dir, list_op_files, read_op_file};
use crate::replica::{ImportDisposition, Replica};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FRESHNESS_SECS: u64 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayUri {
    Dir(PathBuf),
    Git(String),
}

impl RelayUri {
    pub fn parse(uri: &str) -> Result<Self> {
        if let Some(path) = uri.strip_prefix("dir:") {
            if path.is_empty() {
                return Err(Error::msg("dir relay URI needs a path"));
            }
            if path.chars().any(char::is_control) {
                return Err(Error::msg(
                    "dir relay URI must not contain control characters",
                ));
            }
            return Ok(Self::Dir(PathBuf::from(path)));
        }
        if uri.starts_with("git:") {
            let remote = parse_git_relay(uri)?;
            return Ok(Self::Git(remote.to_string()));
        }
        let remote = parse_bare_git_relay(uri)?;
        Ok(Self::Git(remote.to_string()))
    }

    pub fn as_string(&self) -> String {
        match self {
            Self::Dir(path) => format!("dir:{}", path.display()),
            Self::Git(remote) => format!("git:{remote}"),
        }
    }
}

fn parse_bare_git_relay(uri: &str) -> Result<&str> {
    if uri.is_empty() {
        return Err(Error::msg(
            "relay URI must start with dir: or git: (iroh/Holepunch not in v1)",
        ));
    }
    if uri.starts_with('-') {
        return Err(Error::msg(
            "relay URI must not start with '-' (option injection rejected)",
        ));
    }
    if uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::msg(
            "relay URI must not contain control characters or whitespace",
        ));
    }
    if let Some(rest) = uri.strip_prefix("git@") {
        validate_scp_git_remote(rest)?;
        return Ok(uri);
    }
    if let Some(rest) = uri.strip_prefix("ssh://") {
        validate_url_git_remote(rest, true)?;
        return Ok(uri);
    }
    if let Some(rest) = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
    {
        validate_url_git_remote(rest, false)?;
        return Ok(uri);
    }
    Err(Error::msg(
        "relay URI must start with dir: or git: (iroh/Holepunch not in v1), or be a safe bare git remote (git@<host>:<path>, ssh://, https://, http://)",
    ))
}

fn validate_scp_git_remote(rest: &str) -> Result<()> {
    let Some((host, path)) = rest.split_once(':') else {
        return Err(Error::msg(
            "bare SSH git relay URI must look like git@<host>:<path>",
        ));
    };
    if !is_valid_host(host, true) {
        return Err(Error::msg("bare SSH git relay URI has an invalid host"));
    }
    validate_remote_path(path, true)
}

fn validate_url_git_remote(rest: &str, is_ssh: bool) -> Result<()> {
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(Error::msg(
            "bare git relay URI must include a repository path",
        ));
    };
    let host_port = if let Some((user, hp)) = authority.split_once('@') {
        if !is_ssh {
            return Err(Error::msg(
                "bare HTTP(S) git relay URI must not include userinfo",
            ));
        }
        if !is_valid_ssh_user(user) {
            return Err(Error::msg("bare SSH git relay URI has an invalid username"));
        }
        hp
    } else {
        authority
    };
    let host = if let Some((h, port)) = host_port.split_once(':') {
        if port.starts_with('0')
            || !port.chars().all(|c| c.is_ascii_digit())
            || port.parse::<u16>().map(|p| p == 0).unwrap_or(true)
        {
            return Err(Error::msg("bare git relay URI has an invalid port"));
        }
        h
    } else {
        host_port
    };
    if !is_valid_host(host, is_ssh) {
        return Err(Error::msg("bare git relay URI has an invalid host"));
    }
    validate_remote_path(path, false)
}

fn is_valid_ssh_user(user: &str) -> bool {
    let mut chars = user.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn is_valid_host(host: &str, allow_underscore: bool) -> bool {
    if host.is_empty() || host.contains("..") {
        return false;
    }
    let Some(first) = host.chars().next() else {
        return false;
    };
    let Some(last) = host.chars().last() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return false;
    }
    host.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '-') || (allow_underscore && c == '_')
    })
}

fn validate_remote_path(path: &str, allow_leading_slash: bool) -> Result<()> {
    let trimmed = if allow_leading_slash {
        path.strip_prefix('/').unwrap_or(path)
    } else {
        path
    };
    if trimmed.is_empty() {
        return Err(Error::msg("bare git relay URI path must not be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(Error::msg(
            "bare git relay URI path must not start with '-'",
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            return Err(Error::msg(
                "bare git relay URI path must not contain empty segments",
            ));
        }
        if seg == "." || seg == ".." {
            return Err(Error::msg(
                "bare git relay URI path must not contain '.' or '..' segments",
            ));
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return Err(Error::msg(
                "bare git relay URI path contains invalid characters",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub pulled: usize,
    pub pushed: usize,
    pub applied: usize,
    pub buffered: usize,
    pub quarantined: usize,
    pub rejected: usize,
    pub push_error: Option<String>,
    pub pull_error: Option<String>,
}

pub fn pull_into(replica: &mut Replica, relay: &RelayUri) -> Result<SyncReport> {
    let mut report = SyncReport::default();
    let known = replica.known_op_ids()?;
    let ops = match relay {
        RelayUri::Dir(root) => collect_new_ops(root, &known)?,
        RelayUri::Git(remote) => {
            let work = git_relay::default_worktree(replica.store_id())?;
            match git_relay::prepare_worktree(remote, &work) {
                Ok(()) => git_relay::pull_ops(&work, &known)?,
                Err(e) => {
                    report.pull_error = Some(e.to_string());
                    return Ok(report);
                }
            }
        }
    };
    report.pulled = ops.len();
    // Multi-pass: op files are content-address ordered, not causal. An item put
    // may appear before its author's `member_add`; retry until fixed-point.
    let mut pending = ops;
    let mut guard = 0;
    while !pending.is_empty() && guard < 64 {
        guard += 1;
        let mut next = Vec::new();
        let mut progress = false;
        for (id, raw) in pending {
            match replica.import_bytes(&raw) {
                Ok(ImportDisposition::Applied) => {
                    report.applied += 1;
                    progress = true;
                }
                Ok(ImportDisposition::Buffered) => {
                    report.buffered += 1;
                    progress = true;
                }
                Ok(ImportDisposition::Quarantined) => {
                    report.quarantined += 1;
                    progress = true;
                }
                Ok(ImportDisposition::RejectedPostRevoke)
                | Ok(ImportDisposition::RejectedUnauthorized) => {
                    report.rejected += 1;
                    progress = true;
                }
                Ok(ImportDisposition::Duplicate) => {
                    progress = true;
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("unknown author key") {
                        next.push((id, raw));
                    } else if report.pull_error.is_none() {
                        report.pull_error = Some(msg);
                    }
                }
            }
        }
        if !progress && !next.is_empty() {
            if report.pull_error.is_none() {
                report.pull_error = Some(format!(
                    "could not import {} ops (unknown authors remain)",
                    next.len()
                ));
            }
            break;
        }
        pending = next;
    }
    replica.set_meta("last_pull_unix", &unix_now_string())?;
    Ok(report)
}

pub fn push_from(replica: &Replica, relay: &RelayUri) -> Result<SyncReport> {
    let mut report = SyncReport::default();
    let local = replica.export_all_raw_with_ids()?;
    let result = match relay {
        RelayUri::Dir(root) => {
            if root.join("replica.db").exists() {
                return Err(Error::msg(
                    "refusing to push: replica.db is present inside the dir: relay",
                ));
            }
            let known_remote: HashSet<String> =
                list_op_files(root)?.into_iter().map(|(id, _)| id).collect();
            let missing: Vec<_> = local
                .iter()
                .filter(|(id, _)| !known_remote.contains(id))
                .map(|(id, raw)| (id.as_str(), raw.as_slice()))
                .collect();
            report.pushed = export_ops_to_dir(root, missing)?;
            Ok(())
        }
        RelayUri::Git(remote) => {
            let work = git_relay::default_worktree(replica.store_id())?;
            git_relay::prepare_worktree(remote, &work)?;
            let known_remote: HashSet<_> = list_op_files(&work)?
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            let missing: Vec<_> = local
                .iter()
                .filter(|(id, _)| !known_remote.contains(id))
                .map(|(id, raw)| (id.as_str(), raw.as_slice()))
                .collect();
            match git_relay::push_ops(&work, missing) {
                Ok(n) => {
                    report.pushed = n;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
    };
    if let Err(e) = result {
        report.push_error = Some(e.to_string());
    } else {
        // best-effort meta; ignore failure
        let _ = replica.set_meta("last_push_unix", &unix_now_string());
    }
    Ok(report)
}

pub fn sync_both(replica: &mut Replica, relay: &RelayUri) -> Result<SyncReport> {
    let mut report = pull_into(replica, relay)?;
    let push = push_from(replica, relay)?;
    report.pushed = push.pushed;
    report.push_error = push.push_error;
    Ok(report)
}

/// Pull when the replica is older than the freshness window.
pub fn maybe_pull_if_stale(replica: &mut Replica, relay: &RelayUri) -> Result<SyncReport> {
    let stale = match replica.get_meta("last_pull_unix")? {
        Some(ts) => match ts.parse::<u64>() {
            Ok(t) => unix_now().saturating_sub(t) > FRESHNESS_SECS,
            Err(_) => true,
        },
        None => true,
    };
    if stale {
        pull_into(replica, relay)
    } else {
        Ok(SyncReport::default())
    }
}

fn collect_new_ops(root: &Path, known: &HashSet<String>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for (op_id, path) in list_op_files(root)? {
        if known.contains(&op_id) {
            continue;
        }
        out.push((op_id, read_op_file(&path)?));
    }
    Ok(out)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_string() -> String {
    unix_now().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_preserves_explicit_dir_and_git() {
        let dir = RelayUri::parse("dir:/tmp/my relay/store").unwrap();
        assert_eq!(dir, RelayUri::Dir(PathBuf::from("/tmp/my relay/store")));
        assert_eq!(dir.as_string(), "dir:/tmp/my relay/store");

        let explicit_ssh = RelayUri::parse("git:git@github.com:org/repo.git").unwrap();
        assert_eq!(
            explicit_ssh,
            RelayUri::Git("git@github.com:org/repo.git".to_string())
        );
        assert_eq!(explicit_ssh.as_string(), "git:git@github.com:org/repo.git");

        let local_git = RelayUri::parse("git:/path/to/local/clone").unwrap();
        assert_eq!(local_git, RelayUri::Git("/path/to/local/clone".to_string()));
        assert_eq!(local_git.as_string(), "git:/path/to/local/clone");

        let local_git_space = RelayUri::parse("git:/tmp/My Folder/repo.git").unwrap();
        assert_eq!(
            local_git_space,
            RelayUri::Git("/tmp/My Folder/repo.git".to_string())
        );

        let explicit_file = RelayUri::parse("git:file:///tmp/repo.git").unwrap();
        assert_eq!(
            explicit_file,
            RelayUri::Git("file:///tmp/repo.git".to_string())
        );

        let explicit_ipv6 = RelayUri::parse("git:ssh://[::1]:2222/org/repo.git").unwrap();
        assert_eq!(
            explicit_ipv6,
            RelayUri::Git("ssh://[::1]:2222/org/repo.git".to_string())
        );

        let explicit_alt_user = RelayUri::parse("git:alice@git.example.com:org/repo.git").unwrap();
        assert_eq!(
            explicit_alt_user,
            RelayUri::Git("alice@git.example.com:org/repo.git".to_string())
        );

        assert!(RelayUri::parse("dir:").is_err());
        assert!(RelayUri::parse("git:").is_err());
    }

    #[test]
    fn parse_normalizes_valid_bare_git_remotes() {
        let valid = [
            "git@github.com:org/repo.git",
            "git@github.com:org/repo",
            "git@gitlab.example.com:group/sub-group/my_repo+1.git",
            "git@git.internal:/srv/git/team.git",
            "git@my_alias:repo.git",
            "git@a:r.git",
            "ssh://git@github.com/org/repo.git",
            "ssh://git@github.com:22/org/repo.git",
            "ssh://alice@git.example.com:2222/team/secrets.git",
            "ssh://git.example.com/team/secrets.git",
            "ssh://git@my_alias/team/secrets.git",
            "https://github.com/org/repo.git",
            "https://gitlab.example.com:8443/group/sub/repo.git",
            "http://127.0.0.1:8080/org/repo.git",
            "http://git.internal/org/repo",
        ];
        for raw in valid {
            let parsed =
                RelayUri::parse(raw).unwrap_or_else(|e| panic!("expected ok for {raw}: {e}"));
            assert_eq!(parsed, RelayUri::Git(raw.to_string()), "raw={raw}");
            assert_eq!(parsed.as_string(), format!("git:{raw}"), "raw={raw}");
            assert_eq!(
                parsed,
                RelayUri::parse(&format!("git:{raw}")).unwrap(),
                "normalized must match explicit git: for {raw}"
            );
        }
    }

    #[test]
    fn parse_rejects_option_injection() {
        let rejected = [
            "-",
            "-u/bin/sh",
            "--upload-pack=sh",
            "-oProxyCommand=id",
            "git:-u/bin/sh",
            "git:--upload-pack=sh",
            "git@-oProxyCommand=id:org/repo.git",
            "git@-evil.com:org/repo.git",
            "git@github.com:-u/repo.git",
            "git@github.com:/-u/repo.git",
            "ssh://-evil@github.com/org/repo.git",
            "ssh://git@-evil.com/org/repo.git",
            "ssh://git@github.com/-u/repo.git",
            "https://-github.com/org/repo.git",
            "https://github.com/-u/repo.git",
            "http://-localhost/org/repo.git",
        ];
        for raw in rejected {
            assert!(
                RelayUri::parse(raw).is_err(),
                "expected option injection rejected: {raw:?}"
            );
        }
    }

    #[test]
    fn parse_rejects_shell_metacharacters() {
        let rejected = [
            "git@github.com:org/repo.git;id",
            "git@github.com:org/$(id).git",
            "git@github.com:org/`id`.git",
            "git@github.com:org/repo.git|cat",
            "git@github.com:org/repo.git&id",
            "git@github.com:org/repo.git>out",
            "git@github.com:org/repo.git<in",
            "git@github.com:org/repo.git'x",
            "git@github.com:org/repo.git\"x",
            "git@github.com:org/repo.git\\x",
            "git@github.com:org/repo.git*",
            "git@github.com:org/repo.git?",
            "git@github.com:org/repo.git#main",
            "git@github.com:~user/repo.git",
            "git@github.com:org/repo.git!x",
            "git@github.com:org/repo.git{a,b}",
            "git@github.com:org/repo.git[0]",
            "git@github.com:org/repo.git=1",
            "git@github.com:org/repo%20name.git",
            "ssh://git@github.com/org/repo.git;id",
            "ssh://[::1]:22/org/repo.git",
            "https://github.com/org/repo.git?ref=main",
            "https://github.com/org/repo.git#main",
            "https://github.com/org/$(id).git",
            "http://localhost:8080/org/repo.git|sh",
            "git:git@github.com:org/repo.git;id",
            "git:git@github.com:org/$(id).git",
            "git:git@github.com:org/`id`.git",
            "git:https://github.com/org/repo.git|cat",
            "git:https://github.com/org/repo.git'x",
            "git:https://github.com/org/repo.git\"x",
            "git:https://github.com/org/repo.git\\x",
            "git:https://github.com/org/repo.git<in",
            "git:https://github.com/org/repo.git>out",
        ];
        for raw in rejected {
            assert!(
                RelayUri::parse(raw).is_err(),
                "expected shell metacharacter rejected: {raw:?}"
            );
        }
    }

    #[test]
    fn parse_rejects_unsupported_schemes_and_malformed_remotes() {
        let rejected = [
            "",
            "iroh:abc123",
            "iroh://abc123",
            "file:///tmp/repo.git",
            "file:/tmp/repo.git",
            "ext::sh",
            "ext::sh -c id",
            "fd::3",
            "git:ext::sh -c id",
            "git:fd::3",
            "git://github.com/org/repo.git",
            "ftp://example.com/repo.git",
            "HTTPS://github.com/org/repo.git",
            "/path/to/local/repo.git",
            "alice@github.com:org/repo.git",
            "git@github.com/org/repo.git",
            "git@github.com/foo:bar",
            "git@:org/repo.git",
            "git@github.com:",
            "git@github.com:/",
            "git@github.com:org//repo.git",
            "git@github.com:org/../repo.git",
            "git@github.com:org/./repo.git",
            "git@github.com:org/repo.git/",
            "git@github.com:org/repo.git:extra",
            "git@host..com:org/repo.git",
            "git@.github.com:org/repo.git",
            "git@github.com.:org/repo.git",
            "git@github.com-:org/repo.git",
            "ssh://git@github.com",
            "ssh://git@github.com/",
            "ssh://user:pass@github.com/org/repo.git",
            "ssh://@github.com/org/repo.git",
            "ssh://a@b@github.com/org/repo.git",
            "ssh://git@github.com:0/org/repo.git",
            "ssh://git@github.com:022/org/repo.git",
            "ssh://git@github.com:99999/org/repo.git",
            "ssh://git@github.com:abc/org/repo.git",
            "ssh://git@github.com:/org/repo.git",
            "https://github.com",
            "https://github.com/",
            "https://user:token@github.com/org/repo.git",
            "https://github.com@evil.com/org/repo.git",
            "https://my_host/org/repo.git",
            "https://github.com:443:80/org/repo.git",
            "https:///org/repo.git",
            "https://github.com/org/repo.git/../../secret",
            "http://github.com//org/repo.git",
        ];
        for raw in rejected {
            assert!(
                RelayUri::parse(raw).is_err(),
                "expected unsupported/malformed rejected: {raw:?}"
            );
        }
    }

    #[test]
    fn parse_rejects_control_chars_and_whitespace() {
        let rejected = [
            " git@github.com:org/repo.git",
            "git@github.com:org/repo.git ",
            "git@github.com:org/repo.git foo",
            "git@github.com:org/repo.git\t",
            "git@github.com:org/repo.git\n",
            "git@github.com:org/repo.git\r\n",
            "git@github.com:org/repo.git\0",
            "git@github.com:org/repo.git\x1b[31m",
            "git@github.com:org/repo.git\u{00a0}",
            "https://github.com/org/repo.git\n--upload-pack=sh",
            "ssh://git@github.com/org/repo with spaces.git",
            "git:git@github.com:org/repo.git\nfoo",
            "git:git@github.com:org/repo.git\rfoo",
            "git:git@github.com:org/repo.git\tfoo",
            "git:git@github.com:org/repo.git\0",
            "git:my_helper::arg",
            "git:hg://example.com/repo",
            "git:git://github.com/org/repo.git",
            "git:ssh://-oProxyCommand=id/org/repo.git",
            "git:alice@-oProxyCommand=id:org/repo.git",
            "dir:/tmp/a\nb",
            "dir:/tmp/a\rb",
            "dir:/tmp/a\tb",
            "dir:/tmp/a\0b",
            "dir:/tmp/a\x1bb",
            "dir:/tmp/a\x7fb",
        ];
        for raw in rejected {
            assert!(
                RelayUri::parse(raw).is_err(),
                "expected control/whitespace/unsafe relay URI rejected: {raw:?}"
            );
        }
    }
}
