// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use std::{
    fs::{File, OpenOptions},
    path::Path,
    sync::Arc,
};

#[cfg(not(target_os = "wasi"))]
struct LockedFileGuardInner(File);

#[cfg(not(target_os = "wasi"))]
impl Drop for LockedFileGuardInner {
    fn drop(&mut self) {
        log::debug!("Unlocking database lock");

        self.0
            .unlock()
            .inspect_err(|e| {
                log::warn!("Failed to unlock database lock: {e:?}");
            })
            .ok();
    }
}

#[derive(Clone)]
#[expect(unused)]
pub struct LockedFileGuard(Arc<LockedFileGuardInner>);

#[cfg(not(target_os = "wasi"))]
impl LockedFileGuard {
    pub fn create_new(path: &Path) -> crate::Result<Self> {
        log::debug!("Acquiring database lock at {}", path.display());

        let file = match File::create_new(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                OpenOptions::new().read(true).write(true).open(path)?
            }
            e => e?,
        };

        file.try_lock().map_err(|e| match e {
            std::fs::TryLockError::Error(e) => {
                log::error!("Failed to acquire database lock - if this is expected, you can try opening again (maybe wait a little)");
                crate::Error::Io(e)
            }
            std::fs::TryLockError::WouldBlock => crate::Error::Locked,
        })?;

        Ok(Self(Arc::new(LockedFileGuardInner(file))))
    }

    pub fn try_acquire(path: &Path) -> crate::Result<Self> {
        const RETRIES: usize = 3;

        log::debug!("Acquiring database lock at {}", path.display());

        let file = OpenOptions::new().read(true).write(true).open(path)?;

        for i in 1..=RETRIES {
            if let Err(e) = file.try_lock() {
                match e {
                    std::fs::TryLockError::Error(e) => {
                        log::error!("Failed to acquire database lock - if this is expected, you can try opening again (maybe wait a little)");
                        return Err(crate::Error::Io(e));
                    }
                    std::fs::TryLockError::WouldBlock => {
                        if i == RETRIES {
                            return Err(crate::Error::Locked);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
            } else {
                // Success
                break;
            }
        }

        Ok(Self(Arc::new(LockedFileGuardInner(file))))
    }
}

/// WASI preview 1 has no file locks, so a database is owned by whoever
/// created its owner file, which exists exactly while the database is open.
/// Creating it is atomic: it fails if the file exists. An owner that dies
/// without closing the database leaves the file behind, and only the host can
/// know that it is dead; see [`remove_stale_owner`].
///
/// The lock file itself is opened for writing and kept open as well. A host
/// that gives out exclusive file handles (a browser's origin private file
/// system) refuses that while another instance has the database open.
#[cfg(target_os = "wasi")]
struct LockedFileGuardInner {
    _lock_file: File,
    owner_path: std::path::PathBuf,
}

#[cfg(target_os = "wasi")]
impl Drop for LockedFileGuardInner {
    fn drop(&mut self) {
        log::debug!("Releasing database ownership");

        // A temporary database has already deleted its folder.
        if let Err(e) = std::fs::remove_file(&self.owner_path) {
            log::debug!("Failed to remove database owner file: {e:?}");
        }
    }
}

#[cfg(target_os = "wasi")]
fn owner_path(lock_path: &Path) -> std::path::PathBuf {
    lock_path.with_extension("owner")
}

/// Removes the owner file that an instance left behind in the database at
/// `path` when it ended without closing it.
///
/// Only call this when the host guarantees that no other instance has the
/// database open. Two instances that have the same database open corrupt it.
#[cfg(target_os = "wasi")]
pub fn remove_stale_owner<P: AsRef<Path>>(path: P) -> std::io::Result<()> {
    match std::fs::remove_file(owner_path(&path.as_ref().join(crate::file::LOCK_FILE))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(target_os = "wasi")]
impl LockedFileGuard {
    pub fn create_new(path: &Path) -> crate::Result<Self> {
        Self::acquire(path, OpenOptions::new().create(true).truncate(false))
    }

    pub fn try_acquire(path: &Path) -> crate::Result<Self> {
        Self::acquire(path, &mut OpenOptions::new())
    }

    fn acquire(path: &Path, options: &mut OpenOptions) -> crate::Result<Self> {
        use std::io::ErrorKind;

        const EAGAIN: i32 = 6;
        const EBUSY: i32 = 10;

        log::debug!("Acquiring database ownership at {}", path.display());

        let lock_file = options
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                // The host refuses a second exclusive handle.
                Some(EAGAIN | EBUSY) => crate::Error::Locked,
                _ => crate::Error::Io(e),
            })?;

        let owner_path = owner_path(path);
        File::create_new(&owner_path).map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => {
                log::error!(
                    "Database is open in another instance, or one ended without closing it: {} exists",
                    owner_path.display(),
                );
                crate::Error::Locked
            }
            _ => crate::Error::Io(e),
        })?;

        Ok(Self(Arc::new(LockedFileGuardInner {
            _lock_file: lock_file,
            owner_path,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::LockedFileGuard;
    use std::fs::File;

    #[test]
    fn second_guard_is_refused_until_the_first_is_dropped() -> crate::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lock");

        let guard = LockedFileGuard::create_new(&path)?;
        assert!(matches!(
            LockedFileGuard::create_new(&path),
            Err(crate::Error::Locked)
        ));
        assert!(matches!(
            LockedFileGuard::try_acquire(&path),
            Err(crate::Error::Locked)
        ));
        drop(guard);

        let guard = LockedFileGuard::try_acquire(&path)?;
        drop(guard);
        drop(LockedFileGuard::create_new(&path)?);

        Ok(())
    }

    #[cfg(target_os = "wasi")]
    #[test]
    fn stale_owner_is_refused_until_removed() -> crate::Result<()> {
        // WASI has no temporary directory of its own: `tempdir()` panics.
        // The host has to preopen this one.
        let dir = tempfile::tempdir_in("/tmp")?;
        let path = dir.path().join("lock");

        // an instance that ends without running destructors
        std::mem::forget(LockedFileGuard::create_new(&path)?);
        assert!(matches!(
            LockedFileGuard::try_acquire(&path),
            Err(crate::Error::Locked)
        ));

        super::remove_stale_owner(dir.path())?;
        drop(LockedFileGuard::try_acquire(&path)?);
        // nothing to remove is not an error
        super::remove_stale_owner(dir.path())?;

        Ok(())
    }

    #[test]
    fn create_new_acquires_lock_when_file_already_exists() -> crate::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lock");

        File::create(&path)?;

        let _guard = LockedFileGuard::create_new(&path)?;

        Ok(())
    }

    #[test]
    fn try_acquire_acquires_lock_on_existing_file() -> crate::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lock");

        File::create(&path)?;

        let _guard = LockedFileGuard::try_acquire(&path)?;

        Ok(())
    }
}
