//! EXPERIMENT (wasm only): a minimal, **read-only** `OpenDAL` service backed by
//! blocking `std::fs` calls, for hosts (`WASI` preview1) where `OpenDAL`'s own `Fs`
//! service cannot be used because it needs `tokio::fs` (a blocking thread
//! pool) and `tokio` refuses to build `fs` on wasm.
//!
//! `WASI` preview1 file I/O is synchronous, so doing the reads inline in the
//! (single-threaded) executor is what a wasm build has to do anyway.
//!
//! Only `stat` and `read` exist. Every other operation (write, delete, list,
//! ...) is left at `OpenDAL`'s default, which fails with
//! `ErrorKind::Unsupported`: a wasm client built this way cannot push.

use std::{
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::Arc,
};

use opendal::{
    Buffer, Builder, Capability, EntryMode, Error, ErrorKind, Metadata, Result,
    raw::{Access, AccessorInfo, OpRead, OpStat, RpRead, RpStat},
};

#[derive(Debug, Default)]
pub struct WasiFsBuilder {
    root: PathBuf,
}

impl WasiFsBuilder {
    pub fn root(mut self, root: impl Into<PathBuf>) -> Self {
        self.root = root.into();
        self
    }
}

impl Builder for WasiFsBuilder {
    type Config = ();

    fn build(self) -> Result<impl Access> {
        let info = AccessorInfo::default();
        info.set_scheme("wasi-fs")
            .set_root(&self.root.to_string_lossy())
            .set_name("wasi-fs")
            .set_native_capability(Capability {
                read: true,
                stat: true,
                ..Default::default()
            });
        Ok(WasiFs { root: self.root, info: Arc::new(info) })
    }
}

#[derive(Debug, Clone)]
pub struct WasiFs {
    root: PathBuf,
    info: Arc<AccessorInfo>,
}

fn io_err(what: &'static str, path: &str, err: std::io::Error) -> Error {
    let kind = match err.kind() {
        std::io::ErrorKind::NotFound => ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
        _ => ErrorKind::Unexpected,
    };
    Error::new(kind, what)
        .with_context("path", path)
        .set_source(err)
}

impl WasiFs {
    fn resolve(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

impl Access for WasiFs {
    type Reader = Buffer;
    type Writer = ();
    type Lister = ();
    type Deleter = ();

    fn info(&self) -> Arc<AccessorInfo> {
        self.info.clone()
    }

    async fn stat(&self, path: &str, _: OpStat) -> Result<RpStat> {
        let meta = std::fs::metadata(self.resolve(path)).map_err(|e| io_err("stat", path, e))?;
        let mode = if meta.is_dir() {
            EntryMode::DIR
        } else {
            EntryMode::FILE
        };
        Ok(RpStat::new(
            Metadata::new(mode).with_content_length(meta.len()),
        ))
    }

    async fn read(&self, path: &str, args: OpRead) -> Result<(RpRead, Self::Reader)> {
        let mut file =
            std::fs::File::open(self.resolve(path)).map_err(|e| io_err("open", path, e))?;
        let range = args.range();
        file.seek(SeekFrom::Start(range.offset()))
            .map_err(|e| io_err("seek", path, e))?;
        let mut buf = Vec::new();
        match range.size() {
            // A short read is returned as-is, like OpenDAL's own Fs service;
            // Graft checks that it got exactly the bytes it asked for.
            Some(size) => file.take(size).read_to_end(&mut buf),
            None => file.read_to_end(&mut buf),
        }
        .map_err(|e| io_err("read", path, e))?;
        Ok((RpRead::new(), Buffer::from(bytes::Bytes::from(buf))))
    }
}
