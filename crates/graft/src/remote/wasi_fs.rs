//! A minimal READ-ONLY OpenDAL service backed by blocking `std::fs`, used for
//! `RemoteConfig::Fs` on WASI targets.
//!
//! OpenDAL's own `Fs` service needs `tokio::fs` (and tokio's multi-thread
//! runtime), neither of which exist on `wasm32-wasip1`. WASI preview1 file
//! I/O is synchronous anyway, so this service just does blocking reads inside
//! its (immediately ready) futures.
//!
//! Supported: `stat`, `read` (including byte ranges).
//! NOT supported, and failing loudly with `ErrorKind::Unsupported`: `write`,
//! `delete`, `list`, `create_dir`, and everything else the default `Access`
//! methods reject.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::Arc,
};

use opendal::{
    Buffer, Builder, Capability, Configurator, EntryMode, Error, ErrorKind, Metadata, Result,
    raw::{Access, AccessorInfo, OpRead, OpStat, RpRead, RpStat, build_abs_path, normalize_root},
};

pub(super) const SCHEME: &str = "wasi-fs";

/// Config for the service; only exists to satisfy OpenDAL's `Builder`.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct WasiFsConfig {
    root: String,
}

impl Configurator for WasiFsConfig {
    type Builder = WasiFsBuilder;
    fn into_builder(self) -> WasiFsBuilder {
        WasiFsBuilder { config: self }
    }
}

#[derive(Debug, Default)]
pub(super) struct WasiFsBuilder {
    config: WasiFsConfig,
}

impl WasiFsBuilder {
    pub(super) fn new(root: &str) -> Self {
        Self {
            config: WasiFsConfig { root: root.to_string() },
        }
    }
}

impl Builder for WasiFsBuilder {
    type Config = WasiFsConfig;
    fn build(self) -> Result<impl Access> {
        Ok(WasiFs::new(&self.config.root))
    }
}

#[derive(Debug, Clone)]
pub(super) struct WasiFs {
    /// Normalised root, always ending in `/`.
    root: String,
    info: Arc<AccessorInfo>,
}

impl WasiFs {
    pub(super) fn new(root: &str) -> Self {
        let root = normalize_root(root);
        let info = AccessorInfo::default();
        info.set_scheme(SCHEME);
        info.set_name(&root);
        info.set_root(&root);
        info.set_native_capability(Capability {
            read: true,
            stat: true,
            // Reads are range reads; a plain Buffer is returned per request.
            shared: false,
            ..Default::default()
        });
        Self { root, info: Arc::new(info) }
    }

    fn path(&self, path: &str) -> PathBuf {
        PathBuf::from(build_abs_path(&self.root, path))
    }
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

impl Access for WasiFs {
    type Reader = Buffer;
    type Writer = ();
    type Lister = ();
    type Deleter = ();

    fn info(&self) -> Arc<AccessorInfo> {
        self.info.clone()
    }

    async fn stat(&self, path: &str, _: OpStat) -> Result<RpStat> {
        let p = self.path(path);
        let md = std::fs::metadata(&p).map_err(|e| io_err("stat", path, e))?;
        let meta = if md.is_dir() {
            Metadata::new(EntryMode::DIR)
        } else {
            Metadata::new(EntryMode::FILE).with_content_length(md.len())
        };
        Ok(RpStat::new(meta))
    }

    async fn read(&self, path: &str, args: OpRead) -> Result<(RpRead, Self::Reader)> {
        let p = self.path(path);
        let mut f = File::open(&p).map_err(|e| io_err("open", path, e))?;
        let range = args.range();
        let len = f.metadata().map_err(|e| io_err("stat", path, e))?.len();
        let start = range.offset();
        if start > len {
            return Err(
                Error::new(ErrorKind::RangeNotSatisfied, "offset past end of file")
                    .with_context("path", path),
            );
        }
        let want = range.size().unwrap_or(len - start).min(len - start);
        f.seek(SeekFrom::Start(start))
            .map_err(|e| io_err("seek", path, e))?;
        let mut buf = vec![0u8; want as usize];
        f.read_exact(&mut buf)
            .map_err(|e| io_err("read", path, e))?;
        Ok((RpRead::new(), Buffer::from(buf)))
    }
}
