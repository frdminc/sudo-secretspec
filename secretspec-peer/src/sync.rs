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
            return Ok(Self::Dir(PathBuf::from(path)));
        }
        if uri.starts_with("git:") {
            let remote = parse_git_relay(uri)?;
            return Ok(Self::Git(remote.to_string()));
        }
        Err(Error::msg(
            "relay URI must start with dir: or git: (iroh/Holepunch not in v1)",
        ))
    }

    pub fn as_string(&self) -> String {
        match self {
            Self::Dir(path) => format!("dir:{}", path.display()),
            Self::Git(remote) => format!("git:{remote}"),
        }
    }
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
