// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use std::path::Path;

pub const MAGIC_BYTES: &[u8] = &[b'F', b'J', b'L', 3];

pub const KEYSPACES_FOLDER: &str = "keyspaces";

/// The folder of the blob files of a keyspace
pub const BLOBS_FOLDER: &str = "blobs";

pub const LOCK_FILE: &str = "lock";
pub const VERSION_MARKER: &str = "version";

pub const LSM_CURRENT_VERSION_MARKER: &str = "current";

#[cfg(not(target_os = "windows"))]
pub fn fsync_directory<P: AsRef<Path>>(path: P) -> std::io::Result<()> {
    let path = path.as_ref();

    let file = std::fs::File::open(path).inspect_err(|e| {
        log::error!("Failed to open directory at {}: {e:?}", path.display());
    })?;

    debug_assert!(file.metadata()?.is_dir());

    // std opens directories without the FD_SYNC right, so WASI runtimes that
    // enforce rights (wasmtime) refuse to sync one with EBADF, and others do
    // not support it at all. Any other error is a real one.
    #[cfg(target_os = "wasi")]
    let synced = file.sync_all().or_else(|e| {
        const EBADF: i32 = 8;
        const EINVAL: i32 = 28;
        const EISDIR: i32 = 31;
        const ENOSYS: i32 = 52;
        const ENOTSUP: i32 = 58;
        const ENOTCAPABLE: i32 = 76;
        match e.raw_os_error() {
            Some(EBADF | EINVAL | EISDIR | ENOSYS | ENOTSUP | ENOTCAPABLE) => Ok(()),
            _ => Err(e),
        }
    });
    #[cfg(not(target_os = "wasi"))]
    let synced = file.sync_all();

    synced.inspect_err(|e| {
        log::error!("Failed to fsync directory at {}: {e:?}", path.display());
    })
}

#[cfg(target_os = "windows")]
pub fn fsync_directory<P: AsRef<Path>>(_path: P) -> std::io::Result<()> {
    // Cannot fsync directory on Windows
    Ok(())
}
