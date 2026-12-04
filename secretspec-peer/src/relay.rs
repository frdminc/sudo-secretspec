//! Directory relay helpers: content-addressed `.op` files (not the SQLite replica).

use crate::error::{Error, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub fn op_rel_path(op_id: &str) -> PathBuf {
    let prefix: String = op_id.chars().take(2).collect();
    PathBuf::from("ops")
        .join(prefix)
        .join(format!("{op_id}.op"))
}

pub fn write_op_file(relay_root: &Path, op_id: &str, raw: &[u8]) -> Result<PathBuf> {
    let rel = op_rel_path(op_id);
    let path = relay_root.join(&rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let existing = fs::read(&path)?;
        if existing != raw {
            return Err(Error::msg(format!(
                "op file {} exists with different contents",
                path.display()
            )));
        }
        return Ok(path);
    }
    // Exclusive create.
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(raw)?;
    Ok(path)
}

pub fn export_ops_to_dir<'a>(
    relay_root: &Path,
    ops: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<usize> {
    let mut written = 0;
    for (op_id, raw) in ops {
        let path = write_op_file(relay_root, op_id, raw)?;
        if path.exists() {
            written += 1;
        }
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
    fn content_addressed_round_trip() {
        let dir = tempdir().unwrap();
        let op_id = "abcdef0123456789";
        let raw = b"PEEROP0\0fake".as_slice();
        write_op_file(dir.path(), op_id, raw).unwrap();
        write_op_file(dir.path(), op_id, raw).unwrap(); // idempotent
        let listed = list_op_files(dir.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, op_id);
        assert_eq!(read_op_file(&listed[0].1).unwrap(), raw);
        let err = write_op_file(dir.path(), op_id, b"other").unwrap_err();
        assert!(err.to_string().contains("different contents"));
    }

    #[test]
    fn path_uses_two_char_prefix() {
        assert_eq!(op_rel_path("deadbeef"), PathBuf::from("ops/de/deadbeef.op"));
    }
}
