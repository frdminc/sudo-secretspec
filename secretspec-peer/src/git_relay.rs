//! `git:` relay transport via the system `git` binary (never libgit2).
//!
//! Layout inside the repository matches `dir:`: `ops/<prefix>/<op_id>.op`.
//! Relays never receive `replica.db`.

use crate::error::{Error, Result};
use crate::relay::{export_ops_to_dir, list_op_files, read_op_file};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Parse `git:<url-or-path>` into the URL/path portion.
pub fn parse_git_relay(uri: &str) -> Result<&str> {
    uri.strip_prefix("git:")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("git relay URI must look like git:<url-or-path>"))
}

fn git_env(cmd: &mut Command) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env(
        "GIT_SSH_COMMAND",
        "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
    );
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("git");
    git_env(&mut cmd);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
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

/// Ensure `work` is a git checkout of `remote` (clone or fetch+reset).
pub fn prepare_worktree(remote: &str, work: &Path) -> Result<()> {
    if work.join(".git").exists() {
        // Existing clone: fetch and attempt a fast-forward of the current branch.
        let _ = run_git(work, &["remote", "set-url", "origin", remote]);
        run_git(work, &["fetch", "--prune", "origin"])?;
        // Prefer rebase onto origin/HEAD when available; fall back to leave as-is offline.
        let head = run_git(work, &["symbolic-ref", "-q", "--short", "HEAD"])
            .unwrap_or_else(|_| "main".into());
        let upstream = format!("origin/{head}");
        if run_git(work, &["rev-parse", "--verify", &upstream]).is_ok() {
            let _ = run_git(work, &["rebase", &upstream]);
        }
        return Ok(());
    }
    if let Some(parent) = work.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut cmd = Command::new("git");
    git_env(&mut cmd);
    cmd.args(["clone", "--quiet", remote])
        .arg(work)
        .stdin(Stdio::null())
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
        // Allow empty first commit later.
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

/// Publish missing ops into the worktree and push to origin (best effort).
pub fn push_ops<'a>(
    work: &Path,
    ops: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<usize> {
    let written = export_ops_to_dir(work, ops)?;
    if written == 0 {
        return Ok(0);
    }
    // Refuse replica.db if somehow present.
    if work.join("replica.db").exists() {
        return Err(Error::msg(
            "refusing to push: replica.db present in git relay worktree",
        ));
    }
    run_git(work, &["add", "ops"])?;
    // Commit only when there is something staged.
    let status = run_git(work, &["status", "--porcelain"])?;
    if status.is_empty() {
        return Ok(written);
    }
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
    // Push may fail offline; caller treats that as best-effort.
    let _ = run_git(work, &["push", "-u", "origin", "HEAD"]);
    Ok(written)
}

pub fn default_worktree(store_id: &str) -> Result<PathBuf> {
    Ok(crate::paths::store_dir(store_id)?.join("git-relay"))
}
