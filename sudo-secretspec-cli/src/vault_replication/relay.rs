//! A directory mailbox for an unprivileged ciphertext courier.
//!
//! The directory is untrusted. Enrollment, signatures and a protected cursor
//! decide which envelopes can be applied. A successful write to this mailbox
//! does not acknowledge application on a replica.

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use uuid::Uuid;

use super::MAX_WIRE;

pub struct DirectoryRelay {
    directory: File,
    enrollment: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Published {
    Added,
    AlreadyPresent,
}

impl DirectoryRelay {
    pub fn open(path: &Path, enrollment_digest: [u8; 32]) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let enrollment = enrollment_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            directory,
            enrollment,
        })
    }

    pub fn fetch(&self, sequence: NonZeroU64) -> io::Result<Option<Vec<u8>>> {
        self.read_entry(&self.entry_name(sequence))
    }

    /// Publish one sealed envelope. Repeating an identical write is safe. A
    /// different envelope already present at the position stops publication.
    pub fn publish(&self, sequence: NonZeroU64, bytes: &[u8]) -> io::Result<Published> {
        if bytes.is_empty() || bytes.len() > MAX_WIRE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relay envelope size",
            ));
        }
        let destination = self.entry_name(sequence);
        let name = CString::new(format!(".incoming-{}", Uuid::new_v4().simple()))
            .expect("temporary entry name is ASCII");
        let mut file = self.open_entry(&name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let temporary = TemporaryEntry { relay: self, name };
        file.write_all(bytes)?;
        file.sync_all()?;

        let directory = self.directory.as_raw_fd();
        // Both names are single generated components in the pinned directory.
        // linkat refuses an existing destination instead of overwriting it.
        let linked = unsafe {
            libc::linkat(
                directory,
                temporary.name.as_ptr(),
                directory,
                destination.as_ptr(),
                0,
            )
        };
        let result = if linked == 0 {
            Published::Added
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
            if self.read_entry(&destination)?.as_deref() != Some(bytes) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "replication position already contains different bytes",
                ));
            }
            Published::AlreadyPresent
        };
        drop(temporary);
        self.directory.sync_all()?;
        Ok(result)
    }

    fn entry_name(&self, sequence: NonZeroU64) -> CString {
        CString::new(format!("{}-{sequence}.sealed", self.enrollment))
            .expect("relay entry name is ASCII")
    }

    fn read_entry(&self, name: &CStr) -> io::Result<Option<Vec<u8>>> {
        let file = match self.open_entry(name, libc::O_RDONLY) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay entry must be a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take((MAX_WIRE + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() > MAX_WIRE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid relay envelope size",
            ));
        }
        Ok(Some(bytes))
    }

    fn open_entry(&self, name: &CStr, mode: libc::c_int) -> io::Result<File> {
        // The fd anchors all path lookups to the opened directory. O_NONBLOCK
        // lets us reject a FIFO without waiting for its other end.
        // C variadic promotion widens mode_t (u16 on macOS) to c_uint.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                mode | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // openat returned an owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

struct TemporaryEntry<'a> {
    relay: &'a DirectoryRelay,
    name: CString,
}

impl Drop for TemporaryEntry<'_> {
    fn drop(&mut self) {
        // The temporary name is private to this publication attempt.
        unsafe { libc::unlinkat(self.relay.directory.as_raw_fd(), self.name.as_ptr(), 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_is_idempotent_and_cannot_replace_a_published_envelope() {
        let directory = tempfile::tempdir().unwrap();
        let relay = DirectoryRelay::open(directory.path(), [42; 32]).unwrap();
        let sequence = NonZeroU64::MIN;
        assert_eq!(relay.fetch(sequence).unwrap(), None);
        assert_eq!(
            relay.publish(sequence, b"synthetic ciphertext").unwrap(),
            Published::Added
        );
        assert_eq!(
            relay.publish(sequence, b"synthetic ciphertext").unwrap(),
            Published::AlreadyPresent
        );
        assert_eq!(
            relay
                .publish(sequence, b"synthetic conflicting bytes")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            relay.fetch(sequence).unwrap().unwrap(),
            b"synthetic ciphertext"
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn fetch_does_not_follow_relay_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let relay = DirectoryRelay::open(directory.path(), [42; 32]).unwrap();
        let sequence = NonZeroU64::MIN;
        let entry = relay.entry_name(sequence);
        let link = directory.path().join(entry.to_str().unwrap());
        let fixture = directory.path().join("unrelated-synthetic-fixture");
        std::fs::write(&fixture, b"synthetic unrelated content").unwrap();
        std::os::unix::fs::symlink(&fixture, link).unwrap();
        assert!(relay.fetch(sequence).is_err());
        assert!(relay.publish(sequence, b"synthetic ciphertext").is_err());
        assert_eq!(
            std::fs::read(&fixture).unwrap(),
            b"synthetic unrelated content"
        );
    }
}
