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
pub fn parse_git_relay(uri: &str) -> Result<&str> {
    uri.strip_prefix("git:")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("git relay URI must look like git:<url-or-path>"))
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
    if work.join(".git").exists() || work.join(".git").is_file() {
        run_git(work, &["remote", "set-url", "origin", remote])?;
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
    cmd.args(["clone", "--quiet", remote]).arg(work);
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
        run_git(work, &["remote", "add", "origin", remote])?;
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
}
