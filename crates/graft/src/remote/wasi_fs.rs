//! A minimal `OpenDAL` service backed by blocking `std::fs`
//! calls, for hosts (`WASI` preview 1) where `OpenDAL`'s own `Fs` service
//! cannot be used: it needs `tokio::fs`, a blocking thread pool, which
//! `tokio` does not build on wasm.
//!
//! `WASI` preview 1 file I/O is synchronous, so doing the work inline in the
//! single-threaded executor is what a wasm build has to do anyway.
//!
//! It can read and write objects, which is all Graft does with a remote.
//! Deleting, listing and the rest fail with `ErrorKind::Unsupported`. An object
//! is written to a temporary file and appears under its name complete or not at
//! all. Commits are published by `FsRemote::publish_commit`, as natively.
//!
//! The module only needs `std::fs`, so it is also compiled for native test
//! builds, where its unit tests run. See `docs/wasm.md`.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use opendal::{
    Buffer, Builder, BytesRange, Capability, Error, ErrorKind, Hints, Metadata, MetadataBuilder,
    OperationContext, Result,
    raw::{
        OpCopy, OpCreateDir, OpList, OpPresign, OpRead, OpRename, OpStat, OpWrite, RpCreateDir,
        RpPresign, RpRead, RpRename, RpStat, Service, ServiceInfo, oio,
    },
};

use super::{FS_TMP_DIR, forward_range, unsupported};

/// Most bytes one call to the reader returns. A caller that streams an
/// object (as `Remote::get_commit` does, to enforce its size limit) holds at
/// most this much beyond what it decided to keep.
const READ_CHUNK_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default)]
pub(crate) struct WasiFsBuilder {
    root: PathBuf,
    #[cfg(test)]
    bytes_read: Arc<std::sync::atomic::AtomicU64>,
}

impl WasiFsBuilder {
    pub(crate) fn root(mut self, root: impl Into<PathBuf>) -> Self {
        self.root = root.into();
        self
    }
}

impl Builder for WasiFsBuilder {
    type Config = ();

    /// Fails unless the root exists and is a directory. A missing root (for
    /// example a path the WASI host did not preopen) would otherwise make
    /// every lookup `NotFound`, which reads as an empty remote.
    fn build(self) -> Result<impl Service> {
        let invalid = |message: &'static str| {
            Error::new(ErrorKind::ConfigInvalid, message)
                .with_context("root", self.root.to_string_lossy())
        };
        if self.root.as_os_str().is_empty() {
            return Err(invalid("the filesystem remote has no root"));
        }
        match std::fs::metadata(&self.root) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(invalid("the filesystem remote's root is not a directory")),
            Err(err) => {
                return Err(invalid(
                    "the filesystem remote's root cannot be read; on WASI it must be a \
                     directory the host preopened",
                )
                .set_source(err));
            }
        }
        Ok(WasiFs {
            info: ServiceInfo::new("wasi-fs", self.root.to_string_lossy(), "wasi-fs"),
            root: self.root,
            #[cfg(test)]
            bytes_read: self.bytes_read,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct WasiFs {
    root: PathBuf,
    info: ServiceInfo,
    /// Test-only: total bytes read from files by this service.
    #[cfg(test)]
    bytes_read: Arc<std::sync::atomic::AtomicU64>,
}

fn io_err(what: &'static str, path: &str, err: std::io::Error) -> Error {
    let kind = match err.kind() {
        std::io::ErrorKind::NotFound => ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
        std::io::ErrorKind::AlreadyExists => ErrorKind::ConditionNotMatch,
        _ => ErrorKind::Unexpected,
    };
    Error::new(kind, what)
        .with_context("path", path)
        .set_source(err)
}

impl WasiFs {
    /// Maps an object path to a file under the root.
    ///
    /// Only plain names are accepted. `..`, `.`, an absolute path or a
    /// prefix could name a file outside the root; Graft's own keys never
    /// contain them, so such a path is refused rather than resolved.
    fn resolve(&self, path: &str) -> Result<PathBuf> {
        let mut resolved = self.root.clone();
        for component in Path::new(path).components() {
            match component {
                Component::Normal(name) => resolved.push(name),
                Component::ParentDir
                | Component::CurDir
                | Component::RootDir
                | Component::Prefix(_) => {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "object path must be relative and must not contain `.` or `..`",
                    )
                    .with_context("path", path));
                }
            }
        }
        Ok(resolved)
    }
}

impl Service for WasiFs {
    type Reader = oio::StreamReader<WasiFsObject>;
    type Writer = WasiFsWriter;
    type Lister = ();
    type Deleter = ();
    type Copier = ();
    type Composer = ();

    fn info(&self) -> ServiceInfo {
        self.info.clone()
    }

    fn capability(&self) -> Capability {
        Capability::new()
            .with_read(true)
            .with_stat(true)
            .with_write(true)
            .with_write_can_empty(true)
            .with_write_can_multi(true)
            .with_write_with_if_not_exists(true)
    }

    fn hints(&self) -> Hints {
        // `stat` resolves directories itself.
        Hints::new().with_dir_stat(true)
    }

    async fn stat(&self, _: &OperationContext, path: &str, _: OpStat) -> Result<RpStat> {
        let meta = std::fs::metadata(self.resolve(path)?).map_err(|e| io_err("stat", path, e))?;
        let meta = if meta.is_dir() {
            MetadataBuilder::dir()
        } else {
            MetadataBuilder::file(meta.len())
        };
        Ok(RpStat::new(meta.build()))
    }

    /// Refuses a path that is not below the root. The file is opened for each
    /// range that is read, so that is where a missing object is reported.
    fn read(&self, _: &OperationContext, path: &str, _: OpRead) -> Result<Self::Reader> {
        Ok(oio::StreamReader::new(WasiFsObject {
            file: self.resolve(path)?,
            path: path.to_string(),
            #[cfg(test)]
            bytes_read: self.bytes_read.clone(),
        }))
    }

    fn write(&self, _: &OperationContext, path: &str, args: OpWrite) -> Result<Self::Writer> {
        let target = self.resolve(path)?;
        if target == self.root {
            return Err(Error::new(ErrorKind::IsADirectory, "write").with_context("path", path));
        }
        let tmp_dir = self.root.join(FS_TMP_DIR);
        std::fs::create_dir_all(&tmp_dir).map_err(|e| io_err("create directory", path, e))?;
        let tmp = tempfile::NamedTempFile::new_in(&tmp_dir)
            .map_err(|e| io_err("create temporary file", path, e))?;
        Ok(WasiFsWriter {
            tmp: Some(tmp),
            written: 0,
            target,
            if_not_exists: args.if_not_exists(),
            path: path.to_string(),
        })
    }

    async fn create_dir(
        &self,
        _: &OperationContext,
        _: &str,
        _: OpCreateDir,
    ) -> Result<RpCreateDir> {
        Err(unsupported())
    }

    fn delete(&self, _: &OperationContext) -> Result<Self::Deleter> {
        Err(unsupported())
    }

    fn list(&self, _: &OperationContext, _: &str, _: OpList) -> Result<Self::Lister> {
        Err(unsupported())
    }

    fn copy(&self, _: &OperationContext, _: &str, _: &str, _: OpCopy) -> Result<Self::Copier> {
        Err(unsupported())
    }

    async fn rename(
        &self,
        _: &OperationContext,
        _: &str,
        _: &str,
        _: OpRename,
    ) -> Result<RpRename> {
        Err(unsupported())
    }

    async fn presign(&self, _: &OperationContext, _: &str, _: OpPresign) -> Result<RpPresign> {
        Err(unsupported())
    }
}

/// An object that ranges are read from.
pub(crate) struct WasiFsObject {
    file: PathBuf,
    path: String,
    #[cfg(test)]
    bytes_read: Arc<std::sync::atomic::AtomicU64>,
}

impl oio::StreamRead for WasiFsObject {
    async fn open(&self, range: BytesRange) -> Result<(RpRead, Box<dyn oio::ReadStreamDyn>)> {
        let (offset, size) = forward_range(range)?;
        let path = self.path.as_str();
        let mut file = File::open(&self.file).map_err(|e| io_err("open", path, e))?;
        let meta = file.metadata().map_err(|e| io_err("stat", path, e))?;
        if meta.is_dir() {
            return Err(Error::new(ErrorKind::IsADirectory, "read").with_context("path", path));
        }
        // The bytes of the requested range that exist. A range that starts
        // at or past the end of the file is empty, and one that runs past
        // the end is cut short. An `Operator` turns a range that is empty or
        // short into an error.
        let available = meta.len().saturating_sub(offset);
        let remaining = size.map_or(available, |size| size.min(available));
        if remaining > 0 {
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| io_err("seek", path, e))?;
        }
        let reader = WasiFsReader {
            file,
            remaining,
            path: self.path.clone(),
            #[cfg(test)]
            bytes_read: self.bytes_read.clone(),
        };
        Ok((RpRead::default(), Box::new(reader)))
    }
}

/// Writes an object to a temporary file, which `close` syncs and gives its
/// name. A writer that is dropped or aborted before that leaves nothing.
pub(crate) struct WasiFsWriter {
    /// Taken when the writer is closed or aborted.
    tmp: Option<tempfile::NamedTempFile>,
    written: u64,
    target: PathBuf,
    if_not_exists: bool,
    path: String,
}

impl WasiFsWriter {
    fn finished(&self) -> Error {
        Error::new(ErrorKind::Unexpected, "the writer is closed").with_context("path", &self.path)
    }

    /// Gives the file its name: with a hard link, which fails if the name is
    /// taken, or by replacing whatever has it.
    fn publish(&self, tmp: tempfile::NamedTempFile) -> std::io::Result<()> {
        tmp.as_file().sync_all()?;
        let parent = self.target.parent().expect("the target is below the root");
        std::fs::create_dir_all(parent)?;
        if self.if_not_exists {
            // `tmp` removes the temporary name when it is dropped.
            std::fs::hard_link(tmp.path(), &self.target)
        } else {
            let (_, tmp) = tmp.into_parts();
            std::fs::rename(&tmp, &self.target)?;
            // The path no longer exists, so there is nothing to clean up.
            let _ = tmp.keep();
            Ok(())
        }
    }
}

impl oio::Write for WasiFsWriter {
    async fn write(&mut self, data: Buffer) -> Result<()> {
        let Some(tmp) = &mut self.tmp else {
            return Err(self.finished());
        };
        for chunk in data {
            tmp.write_all(&chunk)
                .map_err(|e| io_err("write", &self.path, e))?;
            self.written += chunk.len() as u64;
        }
        Ok(())
    }

    async fn close(&mut self) -> Result<Metadata> {
        let tmp = self.tmp.take().ok_or_else(|| self.finished())?;
        self.publish(tmp)
            .map_err(|e| io_err("publish", &self.path, e))?;
        Ok(MetadataBuilder::file(self.written).build())
    }

    async fn abort(&mut self) -> Result<()> {
        self.tmp = None;
        Ok(())
    }
}

/// Reads a range of a file in chunks of at most `READ_CHUNK_BYTES`.
pub(crate) struct WasiFsReader {
    file: File,
    /// Bytes of the requested range not yet returned.
    remaining: u64,
    path: String,
    #[cfg(test)]
    bytes_read: Arc<std::sync::atomic::AtomicU64>,
}

impl oio::ReadStream for WasiFsReader {
    /// Returns the next chunk, or an empty buffer at the end of the range.
    async fn read(&mut self) -> Result<Buffer> {
        let want = self.remaining.min(READ_CHUNK_BYTES) as usize;
        if want == 0 {
            return Ok(Buffer::new());
        }
        let mut chunk = vec![0u8; want];
        let mut filled = 0;
        // Fill the chunk unless the file ends first (it was truncated after
        // it was opened); then the range ends there.
        while filled < want {
            match self.file.read(&mut chunk[filled..]) {
                Ok(0) => {
                    self.remaining = 0;
                    break;
                }
                Ok(n) => {
                    filled += n;
                    self.remaining -= n as u64;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(io_err("read", &self.path, err)),
            }
        }
        chunk.truncate(filled);
        #[cfg(test)]
        self.bytes_read
            .fetch_add(filled as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(Buffer::from(bytes::Bytes::from(chunk)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use opendal::Operator;

    use super::*;
    use crate::{
        core::{LogId, lsn::LSN},
        remote::{Remote, RemoteErr, RemotePath},
    };

    struct Fixture {
        dir: tempfile::TempDir,
        bytes_read: Arc<AtomicU64>,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture {
                dir: crate::testutil::tempdir().unwrap(),
                bytes_read: Arc::default(),
            }
        }

        fn builder(&self) -> WasiFsBuilder {
            WasiFsBuilder {
                root: self.dir.path().to_path_buf(),
                bytes_read: self.bytes_read.clone(),
            }
        }

        fn operator(&self) -> Operator {
            Operator::new(self.builder()).unwrap()
        }

        fn write(&self, path: &str, data: &[u8]) {
            let path = self.dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, data).unwrap();
        }

        fn bytes_read(&self) -> u64 {
            self.bytes_read.load(Ordering::Relaxed)
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn build_err(root: impl Into<PathBuf>) -> Error {
        match Operator::new(WasiFsBuilder::default().root(root)) {
            Ok(_) => panic!("the root was accepted"),
            Err(err) => err,
        }
    }

    #[test]
    fn build_requires_an_existing_directory_root() {
        let fx = Fixture::new();
        fx.write("file", b"x");

        let missing = build_err(fx.dir.path().join("missing"));
        assert_eq!(missing.kind(), ErrorKind::ConfigInvalid);
        let not_a_dir = build_err(fx.dir.path().join("file"));
        assert_eq!(not_a_dir.kind(), ErrorKind::ConfigInvalid);
        assert!(not_a_dir.to_string().contains("not a directory"));
        let empty = build_err("");
        assert_eq!(empty.kind(), ErrorKind::ConfigInvalid);

        Operator::new(WasiFsBuilder::default().root(fx.dir.path())).unwrap();
    }

    #[tokio::test]
    async fn a_missing_object_is_not_found() {
        let op = Fixture::new().operator();
        assert_eq!(
            op.stat("a/b").await.unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            op.read("a/b").await.unwrap_err().kind(),
            ErrorKind::NotFound
        );
        let reader = op.reader("a/b").await.unwrap();
        let err = reader.read(..).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn stat_and_full_read() {
        let fx = Fixture::new();
        let data = pattern(5000);
        fx.write("dir/object", &data);
        fx.write("empty", b"");
        let op = fx.operator();

        let meta = op.stat("dir/object").await.unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.content_length(), 5000);
        assert!(op.stat("dir").await.unwrap().is_dir());
        assert_eq!(op.read("dir/object").await.unwrap().to_vec(), data);
        assert_eq!(op.read("empty").await.unwrap().len(), 0);
        assert_eq!(fx.bytes_read(), 5000);
    }

    fn ctx() -> OperationContext {
        OperationContext::new()
    }

    /// Opens a range straight from the service.
    async fn open(fs: &impl Service, path: &str, range: BytesRange) -> Box<dyn oio::ReadStreamDyn> {
        let object = fs.read(&ctx(), path, OpRead::new()).unwrap();
        oio::Read::open(&object, range).await.unwrap().1
    }

    /// Reads `range` straight from the service, as `OpenDAL` does for one
    /// request, and returns the chunks the reader yields.
    async fn read_chunks(fs: &impl Service, path: &str, range: BytesRange) -> Vec<Vec<u8>> {
        let mut reader = open(fs, path, range).await;
        let mut chunks = Vec::new();
        loop {
            let chunk = oio::ReadStream::read(&mut reader).await.unwrap();
            if chunk.is_empty() {
                // The end is stable: reading again yields nothing more.
                assert!(oio::ReadStream::read(&mut reader).await.unwrap().is_empty());
                return chunks;
            }
            chunks.push(chunk.to_vec());
        }
    }

    #[tokio::test]
    async fn ranged_reads() {
        let fx = Fixture::new();
        let data = pattern(1000);
        fx.write("object", &data);
        let fs = fx.builder().build().unwrap();
        let read = async |offset: u64, size: Option<u64>| {
            read_chunks(&fs, "object", BytesRange::new(offset, size))
                .await
                .concat()
        };

        assert_eq!(read(0, Some(10)).await, &data[..10], "start");
        assert_eq!(read(400, Some(200)).await, &data[400..600], "middle");
        assert_eq!(read(900, Some(100)).await, &data[900..], "exactly to EOF");
        assert_eq!(read(900, None).await, &data[900..], "open ended");
        assert_eq!(read(0, None).await, data, "whole object");
        // A range that runs past the end is cut short at the end.
        assert_eq!(read(900, Some(500)).await, &data[900..], "past EOF");
        // A range that starts at or past the end is empty.
        assert!(read(1000, Some(10)).await.is_empty(), "starts at EOF");
        assert!(read(5000, Some(10)).await.is_empty(), "starts past EOF");
        assert!(read(5000, None).await.is_empty(), "open ended past EOF");
        assert!(read(100, Some(0)).await.is_empty(), "zero length");

        // The same through an Operator.
        let op = fx.operator();
        let got = op.read_with("object").range(400..600).await.unwrap();
        assert_eq!(got.to_vec(), &data[400..600]);
        let got = op.read_with("object").range(900..).await.unwrap();
        assert_eq!(got.to_vec(), &data[900..]);
    }

    #[tokio::test]
    async fn the_reader_yields_bounded_chunks() {
        let fx = Fixture::new();
        let chunk = READ_CHUNK_BYTES as usize;
        let data = pattern(2 * chunk + chunk / 2);
        fx.write("object", &data);
        let fs = fx.builder().build().unwrap();

        let chunks = read_chunks(&fs, "object", BytesRange::new(0, None)).await;
        let sizes: Vec<usize> = chunks.iter().map(Vec::len).collect();
        assert_eq!(sizes, [chunk, chunk, chunk / 2]);
        assert_eq!(chunks.concat(), data);

        // A range is chunked from its own start and ends at its own end.
        let chunks = read_chunks(&fs, "object", BytesRange::new(10, Some(chunk as u64 + 5))).await;
        let sizes: Vec<usize> = chunks.iter().map(Vec::len).collect();
        assert_eq!(sizes, [chunk, 5]);
        assert_eq!(chunks.concat(), &data[10..chunk + 15]);

        // Opening a reader reads nothing; each call reads one chunk.
        let before = fx.bytes_read();
        let mut reader = open(&fs, "object", BytesRange::new(0, None)).await;
        assert_eq!(fx.bytes_read(), before);
        oio::ReadStream::read(&mut reader).await.unwrap();
        assert_eq!(fx.bytes_read(), before + READ_CHUNK_BYTES);
    }

    #[tokio::test]
    async fn a_file_truncated_while_it_is_read_ends_the_range() {
        let fx = Fixture::new();
        fx.write("object", &pattern(3000));
        let fs = fx.builder().build().unwrap();
        let mut reader = open(&fs, "object", BytesRange::new(0, None)).await;
        std::fs::write(fx.dir.path().join("object"), pattern(100)).unwrap();
        assert_eq!(oio::ReadStream::read(&mut reader).await.unwrap().len(), 100);
        assert!(oio::ReadStream::read(&mut reader).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn paths_that_could_leave_the_root_are_refused() {
        let fx = Fixture::new();
        std::fs::create_dir(fx.dir.path().join("root")).unwrap();
        fx.write("outside", b"secret");
        fx.write("root/inside", b"ok");
        let fs = WasiFsBuilder::default()
            .root(fx.dir.path().join("root"))
            .build()
            .unwrap();

        let outside = fx.dir.path().join("outside");
        for path in [
            "../outside",
            "a/../../outside",
            "a/..",
            "..",
            "./inside",
            "/inside",
            outside.to_str().unwrap(),
        ] {
            let err = fs.stat(&ctx(), path, OpStat::new()).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied, "stat {path}");
            let Err(err) = fs.read(&ctx(), path, OpRead::new()) else {
                panic!("read {path} was accepted");
            };
            assert_eq!(err.kind(), ErrorKind::PermissionDenied, "read {path}");
        }
        // A plain relative path, with or without repeated separators, names
        // a file under the root.
        fx.write("root/a/b", b"ok");
        for path in ["inside", "a/b", "a//b"] {
            fs.stat(&ctx(), path, OpStat::new()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn reading_a_directory_is_an_error() {
        let fx = Fixture::new();
        fx.write("dir/object", b"x");
        let err = fx.operator().read("dir").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IsADirectory);
    }

    /// The names of the files below `dir`, relative to it.
    fn files(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() {
                found.extend(files(&path).into_iter().map(|f| format!("{name}/{f}")));
            } else {
                found.push(name);
            }
        }
        found.sort();
        found
    }

    #[tokio::test]
    async fn an_object_appears_when_its_writer_is_closed() {
        let fx = Fixture::new();
        let op = fx.operator();
        let mut writer = op.writer_with("a/b").if_not_exists(true).await.unwrap();
        writer.write(pattern(3000)).await.unwrap();
        writer.write(pattern(100)).await.unwrap();
        assert!(!fx.dir.path().join("a/b").exists());
        let written = writer.close().await.unwrap();
        assert_eq!(written.content_length(), 3100);
        assert_eq!(files(fx.dir.path()), ["a/b"]);
        let expected = [pattern(3000), pattern(100)].concat();
        assert_eq!(op.read("a/b").await.unwrap().to_vec(), expected);

        op.write("empty", "").await.unwrap();
        assert_eq!(files(fx.dir.path()), ["a/b", "empty"]);
    }

    /// A second writer that must create the object fails and changes nothing,
    /// also if the object appeared after it was opened.
    #[tokio::test]
    async fn an_existing_object_is_kept() {
        let fx = Fixture::new();
        let op = fx.operator();
        let mut early = op.writer_with("object").if_not_exists(true).await.unwrap();
        early.write("early").await.unwrap();
        op.write_with("object", "first")
            .if_not_exists(true)
            .await
            .unwrap();
        let err = early.close().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConditionNotMatch);
        let err = op
            .write_with("object", "second")
            .if_not_exists(true)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConditionNotMatch);
        assert_eq!(op.read("object").await.unwrap().to_vec(), b"first");
        // Without the condition the object is replaced.
        op.write("object", "third").await.unwrap();
        assert_eq!(op.read("object").await.unwrap().to_vec(), b"third");
        assert_eq!(files(fx.dir.path()), ["object"]);
    }

    #[tokio::test]
    async fn an_unfinished_write_leaves_nothing() {
        let fx = Fixture::new();
        let op = fx.operator();
        let mut dropped = op.writer("dropped").await.unwrap();
        dropped.write("data").await.unwrap();
        drop(dropped);
        let mut aborted = op.writer("aborted").await.unwrap();
        aborted.write("data").await.unwrap();
        aborted.abort().await.unwrap();
        assert!(files(fx.dir.path()).is_empty());

        let fs = fx.builder().build().unwrap();
        let mut writer = fs.write(&ctx(), "object", OpWrite::new()).unwrap();
        oio::Write::close(&mut writer).await.unwrap();
        assert!(oio::Write::close(&mut writer).await.is_err());
        assert!(oio::Write::write(&mut writer, "x".into()).await.is_err());
        for path in ["../outside", "/", ""] {
            assert!(fs.write(&ctx(), path, OpWrite::new()).is_err(), "{path:?}");
        }
    }

    #[tokio::test]
    async fn deletes_and_lists_are_refused() {
        let fx = Fixture::new();
        fx.write("object", b"data");
        let op = fx.operator();
        let capability = op.info().capability();
        assert!(capability.read() && capability.stat() && capability.write());
        assert!(!capability.delete() && !capability.list());

        let err = op.delete("object").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let err = op.list("/").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let err = op.create_dir("d/").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert_eq!(
            std::fs::read(fx.dir.path().join("object")).unwrap(),
            b"data"
        );
    }

    /// `Remote::get_commit` streams a commit object so that one larger than
    /// its limit is refused without being read whole. That only works if the
    /// service hands the object over in chunks: for an object many times the
    /// limit, the service reads no more than the limit plus one chunk.
    #[tokio::test]
    async fn an_oversized_commit_is_refused_without_reading_it_whole() {
        let fx = Fixture::new();
        let (log, lsn) = (LogId::random(), LSN::FIRST);
        let limit = 3 * READ_CHUNK_BYTES + 17;
        let size = 64 * READ_CHUNK_BYTES;
        let path = fx.dir.path().join(RemotePath::Commit(&log, lsn).build());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // A sparse file: large, without writing its bytes.
        File::create(&path).unwrap().set_len(size).unwrap();

        let remote = Remote {
            store: fx.operator(),
            fs_root: None,
            s3: None,
            creates_checked: Arc::default(),
            commit_size_limit: limit,
            #[cfg(feature = "testutil")]
            commit_check: None,
        };
        let err = remote.get_commit(&log, lsn).await.unwrap_err();
        assert!(
            matches!(err, RemoteErr::CommitTooLarge { limit: l, .. } if l == limit),
            "{err}"
        );
        let read = fx.bytes_read();
        assert!(read > limit, "read {read} bytes, the limit is {limit}");
        assert!(
            read <= limit + READ_CHUNK_BYTES,
            "read {read} of {size} bytes; the limit is {limit}"
        );

        // An object within the limit is still read completely (and then
        // fails to decode: it is all zeroes).
        File::create(&path).unwrap().set_len(limit).unwrap();
        let before = fx.bytes_read();
        let err = remote.get_commit(&log, lsn).await.unwrap_err();
        assert!(!matches!(err, RemoteErr::CommitTooLarge { .. }), "{err}");
        assert_eq!(fx.bytes_read() - before, limit);

        // A missing commit is still the end of the log, not an error.
        assert!(remote.get_commit(&log, lsn.next()).await.unwrap().is_none());
    }
}
