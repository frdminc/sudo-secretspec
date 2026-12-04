//! Directory relay helpers: content-addressed `.op` files (not the SQLite replica).
//!
//! Atomic publish (spec §7.1): temp in same directory → fsync → rename.
//! Readers ignore `*.tmp.*` / `*.partial` names.

use crate::error::{Error, Result};
use rand::RngCore;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn op_rel_path(op_id: &str) -> PathBuf {
    let prefix: String = op_id.chars().take(2).collect();
    PathBuf::from("ops")
        .join(prefix)
        .join(format!("{op_id}.op"))
}

fn is_temp_op_name(name: &str) -> bool {
    name.contains(".tmp.") || name.ends_with(".partial") || name.contains(".partial")
}

/// Write (or replace-if-corrupt) an op file via temp + fsync + rename.
pub fn write_op_file(relay_root: &Path, op_id: &str, raw: &[u8]) -> Result<PathBuf> {
    let rel = op_rel_path(op_id);
    let path = relay_root.join(&rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    if path.exists() {
        match fs::read(&path) {
            Ok(existing) if existing == raw => return Ok(path),
            Ok(existing) if looks_corrupt(&existing, op_id) => {
                // Replace via the same atomic sequence below.
            }
            Ok(_) => {
                return Err(Error::msg(format!(
                    "op file {} exists with different valid contents",
                    path.display()
                )));
            }
            Err(_) => {
                // Unreadable → replace.
            }
        }
    }

    atomic_publish(&path, raw)?;
    Ok(path)
}

fn looks_corrupt(existing: &[u8], expected_op_id: &str) -> bool {
    // Truncated / empty / missing magic → corrupt.
    if existing.len() < 8 || &existing[..8] != b"PEEROP1\0" {
        return true;
    }
    // Best-effort: if the file does not contain the op_id string, treat as corrupt.
    // Full integrity verify belongs to the importer; relay only needs replace-if-corrupt.
    let needle = expected_op_id.as_bytes();
    !existing.windows(needle.len()).any(|w| w == needle)
}

fn atomic_publish(final_path: &Path, raw: &[u8]) -> Result<()> {
    let parent = final_path
        .parent()
        .ok_or_else(|| Error::msg("op path has no parent"))?;
    let mut rnd = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rnd);
    let tmp_name = format!(
        "{}.tmp.{}",
        final_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("op"),
        hex::encode(rnd)
    );
    let tmp_path = parent.join(tmp_name);

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(raw)?;
        file.sync_all()?;
    }

    // Best-effort directory fsync for durability on crash.
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    fs::rename(&tmp_path, final_path)?;

    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn export_ops_to_dir<'a>(
    relay_root: &Path,
    ops: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<usize> {
    let mut written = 0;
    for (op_id, raw) in ops {
        write_op_file(relay_root, op_id, raw)?;
        written += 1;
    }
    Ok(written)
}

pub fn list_op_files(relay_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let ops_root = relay_root.join("ops");
    if !ops_root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for prefix in fs::read_dir(&ops_root)? {
        let prefix = prefix?;
        if !prefix.file_type()?.is_dir() {
            continue;
        }
        for entry in fs::read_dir(prefix.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_temp_op_name(&name) {
                continue;
            }
            if let Some(op_id) = name.strip_suffix(".op") {
                out.push((op_id.to_string(), entry.path()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub fn read_op_file(path: &Path) -> Result<Vec<u8>> {
    Ok(fs::read(path)?)
}

/// Refuse to place a replica database inside a relay tree.
pub fn assert_not_replica_path(path: &Path) -> Result<()> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if name == "replica.db" || name.ends_with(".db") {
        return Err(Error::msg(
            "refusing to write SQLite replica into a relay directory",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn content_addressed_round_trip_atomic() {
        let dir = tempdir().unwrap();
        let op_id = "abcdef0123456789";
        let mut raw = b"PEEROP1\0".to_vec();
        raw.extend_from_slice(op_id.as_bytes());
        raw.extend_from_slice(b"-body");
        write_op_file(dir.path(), op_id, &raw).unwrap();
        write_op_file(dir.path(), op_id, &raw).unwrap(); // idempotent
        let listed = list_op_files(dir.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, op_id);
        assert_eq!(read_op_file(&listed[0].1).unwrap(), raw);
        let mut other = b"PEEROP1\0".to_vec();
        other.extend_from_slice(op_id.as_bytes());
        other.extend_from_slice(b"-OTHER");
        let err = write_op_file(dir.path(), op_id, &other).unwrap_err();
        assert!(err.to_string().contains("different valid contents"));
    }

    #[test]
    fn replace_corrupt_same_op_id() {
        let dir = tempdir().unwrap();
        let op_id = "deadbeefcafe0001";
        let path = dir.path().join(op_rel_path(op_id));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"truncated").unwrap();
        let mut raw = b"PEEROP1\0".to_vec();
        raw.extend_from_slice(op_id.as_bytes());
        raw.extend_from_slice(b"-full");
        write_op_file(dir.path(), op_id, &raw).unwrap();
        assert_eq!(fs::read(&path).unwrap(), raw);
    }

    #[test]
    fn list_skips_temp_names() {
        let dir = tempdir().unwrap();
        let ops = dir.path().join("ops/ab");
        fs::create_dir_all(&ops).unwrap();
        fs::write(ops.join("ab12.op.tmp.deadbeef"), b"x").unwrap();
        fs::write(ops.join("ab12.op.partial"), b"y").unwrap();
        assert!(list_op_files(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn path_uses_two_char_prefix() {
        assert_eq!(op_rel_path("deadbeef"), PathBuf::from("ops/de/deadbeef.op"));
    }
}
