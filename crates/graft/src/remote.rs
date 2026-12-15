use std::{future, ops::Range, time::Duration};

use crate::core::{LogId, SegmentId, cbe::CBE64, commit::Commit, logref::LogRef, lsn::LSN};
use bilrost::{Message, OwnedMessage};
use bytes::Bytes;
use futures::{
    Stream, StreamExt, TryStreamExt,
    stream::{self, FuturesOrdered},
};
use opendal::{
    ErrorKind, Operator,
    layers::{HttpClientLayer, RetryLayer},
    options::{ReadOptions, WriteOptions},
    raw::HttpClient,
    services::{Fs, MEMORY_SCHEME, Memory, S3, S3_SCHEME},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod segment;

const REMOTE_CONCURRENCY: usize = 5;
const S3_SINGLE_PUT_LIMIT: u64 = 5 * 1024 * 1024 * 1024;
/// Largest commit object this client reads or writes. A commit holds 36
/// bytes of leaf index per changed page, so this allows about 7 million
/// changed pages in one commit.
pub(crate) const MAX_COMMIT_BYTES: u64 = 256 * 1024 * 1024;
/// Most pages one commit may name. A commit published by this client holds
/// a 36 byte leaf index entry per page, so no commit within
/// `MAX_COMMIT_BYTES` can name more.
pub(crate) const MAX_COMMIT_PAGES: usize =
    (MAX_COMMIT_BYTES / crate::core::commit::LEAF_HASH_ENTRY_SIZE as u64) as usize;
/// Most entries in a commit's checkpoint list. Writers list at most the
/// commit's own LSN; each entry costs a reader one re-fetch.
pub(crate) const MAX_COMMIT_CHECKPOINTS: usize = 16;

enum RemotePath<'a> {
    /// Commits are stored at `/logs/{logid}/commits/{CBE64 hex LSN}`
    Commit(&'a LogId, LSN),

    /// Segments are stored at `/segments/{sid}`
    Segment(&'a SegmentId),
}

impl RemotePath<'_> {
    fn build(self) -> String {
        match self {
            Self::Commit(log, lsn) => format!(
                "logs/{}/commits/{}",
                &log.serialize(),
                &CBE64::from(lsn).to_string(),
            ),
            Self::Segment(sid) => format!("segments/{}", &sid.serialize()),
        }
    }
}

#[derive(Error, Debug)]
pub enum RemoteErr {
    #[error("Object store error: {0}")]
    ObjectStore(#[from] opendal::Error),

    #[error("HTTP client setup error: {0}")]
    SetupHttp(#[from] reqwest::Error),

    #[error("Requested commit {expected}, received {actual}")]
    CommitIdentityMismatch { expected: LogRef, actual: LogRef },

    #[error("Invalid segment {sid}: {source}")]
    InvalidSegment {
        sid: SegmentId,
        source: std::io::Error,
    },

    #[error("Segment {sid} is {size} bytes, exceeding the S3 single-PUT limit of {limit} bytes")]
    SegmentTooLarge {
        sid: SegmentId,
        size: u64,
        limit: u64,
    },

    #[error("Commit {commit} is larger than the {limit} byte limit")]
    CommitTooLarge { commit: LogRef, limit: u64 },

    #[error("Invalid commit {commit}: {reason}")]
    InvalidCommit {
        commit: LogRef,
        reason: &'static str,
    },

    #[error("Failed to decode file: {0}")]
    Decode(#[from] bilrost::DecodeError),
}

/// Decodes and structurally validates a commit read from the remote.
///
/// The page set library documents that a malformed encoding can panic, so
/// decoding and validation run under `catch_unwind` and a panic is reported as
/// an invalid commit. This containment relies on unwinding panics.
fn decode_untrusted_commit(bytes: Bytes, logref: impl Fn() -> LogRef) -> Result<Commit> {
    let invalid = |reason| RemoteErr::InvalidCommit { commit: logref(), reason };
    match std::panic::catch_unwind(move || -> Result<Commit> {
        let mut commit = Commit::decode(bytes)?;
        commit
            .validate_untrusted()
            .map_err(|reason| RemoteErr::InvalidCommit { commit: commit.logref(), reason })?;
        Ok(commit)
    }) {
        Ok(result) => result,
        Err(_) => Err(invalid("decoding panicked")),
    }
}

impl RemoteErr {
    fn objectstore_err_kind(&self) -> Option<opendal::ErrorKind> {
        if let RemoteErr::ObjectStore(err) = self {
            Some(err.kind())
        } else {
            None
        }
    }

    /// True when the remote returned data that is malformed or is not what
    /// was asked for, as opposed to a transport or availability failure.
    pub fn is_invalid_data(&self) -> bool {
        matches!(
            self,
            RemoteErr::InvalidCommit { .. }
                | RemoteErr::InvalidSegment { .. }
                | RemoteErr::CommitIdentityMismatch { .. }
                | RemoteErr::CommitTooLarge { .. }
                | RemoteErr::Decode(_)
        )
    }

    pub fn precondition_failed(&self) -> bool {
        matches!(
            self.objectstore_err_kind(),
            Some(opendal::ErrorKind::ConditionNotMatch)
        )
    }

    pub fn is_not_found(&self) -> bool {
        matches!(
            self.objectstore_err_kind(),
            Some(opendal::ErrorKind::NotFound)
        )
    }
}

pub type Result<T> = std::result::Result<T, RemoteErr>;

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteConfig {
    /// In memory object store
    #[default]
    Memory,

    /// On disk object store
    Fs { root: String },

    /// S3 compatible object store
    /// Can load most config and secrets from standard AWS environment variables
    S3Compatible {
        bucket: String,
        prefix: Option<String>,
    },
}

impl RemoteConfig {
    pub fn build(self) -> Result<Remote> {
        Remote::with_config(self)
    }
}

#[derive(Debug, Clone)]
pub struct Remote {
    store: Operator,
}

impl Remote {
    pub fn with_config(config: RemoteConfig) -> Result<Self> {
        let store = match config {
            RemoteConfig::Memory => Operator::new(Memory::default())?.finish(),
            RemoteConfig::Fs { root } => Operator::new(Fs::default().root(&root))?.finish(),
            RemoteConfig::S3Compatible { bucket, prefix } => {
                let mut builder = S3::default().bucket(&bucket);
                if let Some(prefix) = prefix {
                    builder = builder.root(&prefix);
                }
                if let Ok(endpoint) = std::env::var("AWS_ENDPOINT_URL") {
                    builder = builder.endpoint(&endpoint);
                }
                let client_builder = reqwest::ClientBuilder::new()
                    // use http1 to maximize throughput
                    // http2 routes all requests through a single connection
                    .http1_only()
                    // enable hickory DNS resolver for DNS caching
                    .hickory_dns(true)
                    .connect_timeout(Duration::from_secs(5));

                // tcp_user_timeout is only available on linux/android/fuchsia
                #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                let client_builder = client_builder.tcp_user_timeout(Duration::from_secs(60));

                let client = client_builder.build()?;

                Operator::new(builder)?
                    .layer(HttpClientLayer::new(HttpClient::with(client)))
                    .layer(RetryLayer::new())
                    .finish()
            }
        };

        Ok(Self { store })
    }

    /// Streams commits by LSN in the same order as the input iterator.
    /// Stops fetching commits as soon as we receive a `NotFound` error from the
    /// remote, thus even if `lsns` contains every LSN we will stop loading
    /// commits as soon as we reach the end of the log.
    pub fn stream_commits_ordered<I: IntoIterator<Item = LSN>>(
        &self,
        log: &LogId,
        lsns: I,
    ) -> impl Stream<Item = Result<Commit>> {
        // convert the set into a stream of chunks, such that the first chunk
        // only contains the first LSN, and the remaining chunks have a maximum
        // size of REPLAY_CONCURRENCY
        let mut lsns = lsns.into_iter();
        let first_chunk: Vec<LSN> = match lsns.next() {
            Some(lsn) => vec![lsn],
            None => vec![],
        };
        stream::once(future::ready(first_chunk))
            .chain(stream::iter(lsns).chunks(REMOTE_CONCURRENCY))
            .flat_map(|chunk| {
                chunk
                    .into_iter()
                    .map(|lsn| self.get_commit(log, lsn))
                    .collect::<FuturesOrdered<_>>()
            })
            .try_take_while(|result| future::ready(Ok(result.is_some())))
            .map_ok(|result| result.unwrap())
    }

    /// Fetches a single commit, returning None if the commit is not found.
    #[tracing::instrument(level = "trace", err(level = "debug"), skip(self))]
    pub async fn get_commit(&self, log: &LogId, lsn: LSN) -> Result<Option<Commit>> {
        let path = RemotePath::Commit(log, lsn).build();
        let logref = || LogRef::new(log.clone(), lsn);
        // Read the object as a stream and stop as soon as it exceeds the
        // limit, so an oversized object is never buffered whole.
        let read = async {
            let mut stream = self.store.reader(&path).await?.into_stream(..).await?;
            let mut parts = Vec::new();
            let mut size = 0u64;
            while let Some(part) = stream.try_next().await? {
                size = size.saturating_add(part.len() as u64);
                if size > MAX_COMMIT_BYTES {
                    return Ok(None);
                }
                parts.push(part);
            }
            Ok::<_, opendal::Error>(Some(
                parts.into_iter().flatten().collect::<opendal::Buffer>(),
            ))
        };
        match read.await {
            Ok(None) => Err(RemoteErr::CommitTooLarge {
                commit: logref(),
                limit: MAX_COMMIT_BYTES,
            }),
            Ok(Some(res)) => {
                let commit = decode_untrusted_commit(res.to_bytes(), logref)?;
                if commit.log != *log || commit.lsn != lsn {
                    return Err(RemoteErr::CommitIdentityMismatch {
                        expected: logref(),
                        actual: commit.logref(),
                    });
                }
                Ok(Some(commit))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Atomically write a commit to the remote, returning
    /// `RemoteErr::ObjectStore(Error::AlreadyExists)` on a collision
    #[tracing::instrument(level = "debug", err(level = "debug"), skip(self, commit),
        fields(log = %commit.log, lsn = %commit.lsn, sid = ?commit.segment_id())
    )]
    pub async fn put_commit(&self, commit: &Commit) -> Result<()> {
        let path = RemotePath::Commit(commit.log(), commit.lsn()).build();
        let bytes = commit.encode_to_bytes();
        // Never publish a commit that readers would refuse.
        if bytes.len() as u64 > MAX_COMMIT_BYTES {
            return Err(RemoteErr::CommitTooLarge {
                commit: commit.logref(),
                limit: MAX_COMMIT_BYTES,
            });
        }
        self.store
            .write_options(
                &path,
                bytes,
                WriteOptions {
                    // Perform an atomic write operation, returning
                    // a precondition error if the commit already exists
                    if_not_exists: true,
                    concurrent: REMOTE_CONCURRENCY,
                    ..WriteOptions::default()
                },
            )
            .await?;
        Ok(())
    }

    /// The largest segment this remote accepts, if it has a limit.
    pub fn segment_size_limit(&self) -> Option<u64> {
        (self.store.info().scheme() == S3_SCHEME)
            .then(|| S3_SINGLE_PUT_LIMIT.min(usize::MAX as u64))
    }

    /// Creates a segment. An existing ID causes a precondition failure.
    #[tracing::instrument(
        level = "debug",
        err(level = "debug"),
        skip(self, chunks),
        fields(size)
    )]
    pub async fn put_segment<I: IntoIterator<Item = Bytes>>(
        &self,
        sid: &SegmentId,
        chunks: I,
    ) -> Result<()> {
        let path = RemotePath::Segment(sid).build();
        if self.store.info().scheme() == S3_SCHEME {
            // OpenDAL 06f088d omits If-None-Match on multipart completion.
            // One non-contiguous Buffer, with no explicit chunk size, is
            // delivered to the S3 writer as one write and closed with PutObject.
            let parts: Vec<Bytes> = chunks.into_iter().collect();
            let size = parts
                .iter()
                .fold(0u64, |n, part| n.saturating_add(part.len() as u64));
            let limit = S3_SINGLE_PUT_LIMIT.min(usize::MAX as u64);
            if size > limit {
                return Err(RemoteErr::SegmentTooLarge { sid: sid.clone(), size, limit });
            }
            tracing::Span::current().record("size", size);
            self.store
                .write_with(&path, opendal::Buffer::from(parts))
                .if_not_exists(true)
                .await?;
            return Ok(());
        }
        let mut w = self
            .store
            .writer_with(&path)
            .if_not_exists(true)
            .concurrent(REMOTE_CONCURRENCY)
            .await?;
        let mut size = 0;
        for chunk in chunks {
            size += chunk.len();
            w.write(chunk).await?;
        }
        tracing::Span::current().record("size", size);
        w.close().await?;
        Ok(())
    }

    /// Reads a byte range of a segment.
    ///
    /// Returns `InvalidSegment` unless exactly the requested bytes are read,
    /// so a segment shorter than its frame index says is an error on every
    /// backend.
    #[tracing::instrument(level = "debug", err(level = "debug"), skip(self))]
    pub async fn get_segment_range(&self, sid: &SegmentId, bytes: Range<u64>) -> Result<Bytes> {
        let path = RemotePath::Segment(sid).build();
        let short = |len: u64| RemoteErr::InvalidSegment {
            sid: sid.clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("requested bytes {bytes:?} of a segment, got {len}"),
            ),
        };
        // OpenDAL's memory backend panics on a range past the end of the
        // object instead of returning an error, so check the length first.
        if self.store.info().scheme() == MEMORY_SCHEME {
            let len = self.store.stat(&path).await?.content_length();
            if bytes.end > len {
                return Err(short(len.saturating_sub(bytes.start)));
            }
        }
        let buffer = self
            .store
            .read_options(
                &path,
                ReadOptions {
                    range: bytes.clone().into(),
                    concurrent: REMOTE_CONCURRENCY,
                    ..ReadOptions::default()
                },
            )
            .await?;
        if buffer.len() as u64 != bytes.end.saturating_sub(bytes.start) {
            return Err(short(buffer.len() as u64));
        }
        Ok(buffer.to_bytes())
    }

    /// Test-only: replace a segment's raw bytes in remote storage.
    #[cfg(feature = "testutil")]
    pub async fn testonly_replace_segment(&self, sid: &SegmentId, data: Bytes) -> Result<()> {
        let path = RemotePath::Segment(sid).build();
        self.store.write(&path, data).await?;
        Ok(())
    }

    /// Test-only: overwrite a commit in remote storage (bypassing if_not_exists).
    #[cfg(feature = "testutil")]
    pub async fn testonly_replace_commit(&self, commit: &Commit) -> Result<()> {
        let path = RemotePath::Commit(&commit.log, commit.lsn).build();
        self.store.write(&path, commit.encode_to_bytes()).await?;
        Ok(())
    }

    /// TESTONLY: list contents of this remote in a tree-like format
    #[cfg(test)]
    pub async fn testonly_format_tree(&self) -> String {
        use itertools::Itertools;
        use std::collections::BTreeMap;
        use text_trees::{
            AnchorPosition, FormatCharacters, TreeFormatting, TreeNode, TreeOrientation,
        };

        let paths = self
            .store
            .list("")
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.path().split("/").map(|s| s.to_string()).collect_vec())
            .collect_vec();

        #[derive(Default)]
        struct TreeBuilder {
            children: BTreeMap<String, TreeBuilder>,
        }

        impl TreeBuilder {
            fn insert(&mut self, parts: &[String]) {
                if parts.is_empty() {
                    return;
                }

                let first = &parts[0];
                let rest = &parts[1..];

                self.children.entry(first.clone()).or_default().insert(rest);
            }

            fn to_tree_node(self, name: String) -> TreeNode<String> {
                if self.children.is_empty() {
                    // This is a leaf node
                    TreeNode::new(name)
                } else {
                    // This is a directory node
                    let child_nodes = self
                        .children
                        .into_iter()
                        .map(|(name, builder)| builder.to_tree_node(name));
                    TreeNode::with_child_nodes(name, child_nodes)
                }
            }
        }

        let mut root = TreeBuilder::default();
        for path in paths {
            root.insert(&path);
        }

        root.to_tree_node(format!("{:?}", self.store))
            .to_string_with_format(&TreeFormatting {
                prefix_str: None,
                orientation: TreeOrientation::TopDown,
                anchor: AnchorPosition::Left,
                chars: FormatCharacters::box_chars(),
            })
            .unwrap()
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opendal::{
        Buffer,
        raw::{HttpBody, HttpFetch},
    };
    use std::sync::Arc;

    fn s3_with_transport(transport: impl HttpFetch) -> Remote {
        let service = S3::default()
            .bucket("segments-test")
            .region("us-east-1")
            .allow_anonymous();
        let store = Operator::new(service)
            .unwrap()
            .layer(HttpClientLayer::new(HttpClient::with(transport)))
            .finish();
        Remote { store }
    }

    #[test]
    fn pushed_commit_equals_fetched_wire_value() {
        use crate::{
            core::{PageCount, PageIdx, page::Page},
            local::fjall_storage::FjallStorage,
            rt::runtime::Runtime,
            volume_writer::VolumeWrite,
        };

        struct FetchDuringPush(Arc<FjallStorage>);
        impl HttpFetch for FetchDuringPush {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                assert_eq!(req.method(), http::Method::PUT);
                if !req.uri().path().contains("/segments/") {
                    assert!(req.uri().path().contains("/commits/"));
                    // Publish the actual put_commit wire bytes locally before
                    // remote_commit_success compares them to the in-memory commit.
                    let commit = Commit::decode(req.into_body()).unwrap();
                    let log = commit.log.clone();
                    self.0
                        .read_write()
                        .store_fetched_commits(&log, vec![commit], None)
                        .unwrap();
                }
                Ok(http::Response::new(HttpBody::new(stream::empty(), Some(0))))
            }
        }

        let tokio = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let remote = s3_with_transport(FetchDuringPush(storage.clone()));
        let runtime = Runtime::new(
            tokio.handle().clone(),
            Arc::new(remote),
            storage,
            None,
            false,
        );
        let volume = runtime.volume_open(None, None, None).unwrap();
        for lsn in [LSN::FIRST, LSN::FIRST.next()] {
            let with_pages = lsn == LSN::FIRST;
            let mut tx = runtime.volume_writer(volume.vid.clone()).unwrap();
            if with_pages {
                tx.write_page(PageIdx::FIRST, Page::test_filled(7)).unwrap();
            } else {
                tx.soft_truncate(PageCount::new(2)).unwrap();
            }
            tx.commit().unwrap();
            runtime.volume_push(volume.vid.clone()).unwrap();
            let stored = runtime.get_commit(&volume.remote, lsn).unwrap().unwrap();
            assert_eq!(stored.segment_idx.is_some(), with_pages);
            assert_eq!(stored.leaf_hashes.is_empty(), !with_pages);
            assert_eq!(stored.is_checkpoint(), with_pages);
        }
    }

    fn decode_local(commit: &Commit) -> Result<Commit> {
        let logref = commit.logref();
        decode_untrusted_commit(commit.encode_to_bytes(), move || logref.clone())
    }

    fn commit_with_pages(
        lsn: LSN,
        page_count: crate::core::PageCount,
        pages: crate::core::pageset::PageSet,
        frame_pages: usize,
    ) -> Commit {
        use crate::core::commit::{SegmentFrameIdx, SegmentIdx};
        let values: Vec<_> = pages.iter().collect();
        let frames = values
            .chunks(frame_pages)
            .map(|chunk| SegmentFrameIdx::new(1, *chunk.last().unwrap()))
            .collect();
        Commit::new(LogId::random(), lsn, page_count).with_segment_idx(Some(
            SegmentIdx::new(SegmentId::random(), pages).with_frames(frames),
        ))
    }

    #[test]
    fn huge_compact_pageset_rejected_quickly() {
        use crate::core::{
            PageCount, PageIdx,
            commit::{SegmentFrameIdx, SegmentIdx},
            pageset::PageSet,
        };
        let commit =
            Commit::new(LogId::random(), LSN::FIRST, PageCount::MAX).with_segment_idx(Some(
                SegmentIdx::new(
                    SegmentId::random(),
                    PageSet::from_range(PageIdx::FIRST..=PageIdx::LAST),
                )
                .with_frames(
                    [SegmentFrameIdx::new(1, PageIdx::LAST)]
                        .into_iter()
                        .collect(),
                ),
            ));
        let bytes = commit.encode_to_bytes();
        assert!(bytes.len() < 1024, "encoding is {} bytes", bytes.len());
        let logref = commit.logref();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(decode_untrusted_commit(bytes, move || logref.clone()));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("decoding a compact page set of 4 billion pages did not finish in 5s");
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn frame_with_too_many_pages_rejected() {
        use crate::core::{PageCount, PageIdx, pageset::PageSet};
        let range = |n| PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(n).unwrap());
        // A frame of exactly 64 pages is what the writer produces.
        let ok = commit_with_pages(LSN::FIRST, PageCount::new(128), range(128), 64);
        decode_local(&ok).unwrap();
        let bad = commit_with_pages(LSN::FIRST, PageCount::new(65), range(65), 65);
        let result = decode_local(&bad);
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn checkpoint_list_structure_rejected() {
        use crate::core::{PageCount, PageIdx, pageset::PageSet};
        use thin_vec::ThinVec;
        let lsn = LSN::new(3);
        let full = || {
            commit_with_pages(
                lsn,
                PageCount::new(3),
                PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(3).unwrap()),
                64,
            )
        };
        let partial = || {
            commit_with_pages(
                lsn,
                PageCount::new(3),
                PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(2).unwrap()),
                64,
            )
        };
        let lsns = |v: &[u64]| v.iter().map(|&n| LSN::new(n)).collect::<ThinVec<_>>();

        // What writers produce, and an announcement of older checkpoints.
        let accepted = [
            full().with_checkpoints(lsns(&[3])),
            full().with_checkpoints(lsns(&[1, 3])),
            partial(),
            partial().with_checkpoints(lsns(&[1, 2])),
            Commit::new(LogId::random(), lsn, PageCount::ZERO).with_checkpoints(lsns(&[3])),
        ];
        for commit in accepted {
            decode_local(&commit).unwrap_or_else(|err| panic!("{commit:?}: {err}"));
        }

        let too_long: Vec<u64> = (1..=MAX_COMMIT_CHECKPOINTS as u64 + 1).collect();
        let rejected = [
            ("not increasing", partial().with_checkpoints(lsns(&[2, 1]))),
            ("duplicate", partial().with_checkpoints(lsns(&[2, 2]))),
            ("forward reference", partial().with_checkpoints(lsns(&[4]))),
            ("too long", partial().with_checkpoints(lsns(&too_long))),
            (
                "self checkpoint with missing page",
                partial().with_checkpoints(lsns(&[3])),
            ),
            (
                "self checkpoint without pages",
                Commit::new(LogId::random(), lsn, PageCount::new(3)).with_checkpoints(lsns(&[3])),
            ),
        ];
        for (case, commit) in rejected {
            let result = decode_local(&commit);
            assert!(
                matches!(result, Err(RemoteErr::InvalidCommit { .. })),
                "{case}: {result:?}"
            );
        }
    }

    #[test]
    fn pages_beyond_page_count_rejected() {
        use crate::core::{PageCount, PageIdx, commit::LeafHashIndex, pageset::PageSet};
        let pages = PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(3).unwrap());
        let result = decode_local(&commit_with_pages(
            LSN::FIRST,
            PageCount::new(2),
            pages.clone(),
            64,
        ));
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );

        // A leaf index must have exactly one entry for each page.
        let base = commit_with_pages(LSN::FIRST, PageCount::new(3), pages, 64);
        let entries = |n: u32| {
            (1..=n)
                .map(|i| (PageIdx::try_new(i).unwrap(), [0u8; 32]))
                .collect::<Vec<_>>()
        };
        decode_local(
            &base
                .clone()
                .with_leaf_hashes(LeafHashIndex::new(&entries(3))),
        )
        .unwrap();
        for n in [2, 4] {
            let commit = base
                .clone()
                .with_leaf_hashes(LeafHashIndex::new(&entries(n)));
            let result = decode_local(&commit);
            assert!(
                matches!(result, Err(RemoteErr::InvalidCommit { .. })),
                "{n} entries: {result:?}"
            );
        }
        let no_pages = Commit::new(LogId::random(), LSN::FIRST, PageCount::new(3))
            .with_leaf_hashes(LeafHashIndex::new(&entries(1)));
        assert!(matches!(
            decode_local(&no_pages),
            Err(RemoteErr::InvalidCommit { .. })
        ));
    }

    #[tokio::test]
    async fn get_commit_checks_requested_identity() {
        let remote = RemoteConfig::Memory.build().unwrap();
        let commit = Commit::new(LogId::random(), LSN::FIRST, crate::core::PageCount::ZERO);
        for (log, lsn) in [
            (LogId::random(), commit.lsn),
            (commit.log.clone(), commit.lsn.next()),
        ] {
            let path = RemotePath::Commit(&log, lsn).build();
            remote
                .store
                .write(&path, commit.encode_to_bytes())
                .await
                .unwrap();
            assert!(matches!(remote.get_commit(&log, lsn).await,
                Err(RemoteErr::CommitIdentityMismatch { expected, actual })
                if expected == LogRef::new(log, lsn) && actual == commit.logref()));
        }
    }

    async fn check_segment_collision(remote: Remote) {
        let sid = SegmentId::random();
        remote
            .put_segment(
                &sid,
                [Bytes::from_static(b"abc"), Bytes::from_static(b"def")],
            )
            .await
            .unwrap();
        let second = remote
            .put_segment(&sid, [Bytes::from_static(b"replace")])
            .await;
        assert_eq!(
            &remote.get_segment_range(&sid, 0..6).await.unwrap()[..],
            b"abcdef"
        );
        assert!(second.unwrap_err().precondition_failed());
    }

    async fn check_segment_range_past_end(remote: Remote) {
        use futures::FutureExt;
        use std::panic::AssertUnwindSafe;
        let sid = SegmentId::random();
        remote
            .put_segment(&sid, [Bytes::from_static(b"abcdef")])
            .await
            .unwrap();
        assert_eq!(
            &remote.get_segment_range(&sid, 2..6).await.unwrap()[..],
            b"cdef"
        );
        for range in [0..10, 4..7, 8..10] {
            let result = AssertUnwindSafe(remote.get_segment_range(&sid, range.clone()))
                .catch_unwind()
                .await;
            let result = result.unwrap_or_else(|_| panic!("range {range:?} panicked"));
            assert!(result.is_err(), "range {range:?}: {result:?}");
        }
    }

    #[tokio::test]
    async fn segment_range_past_end_is_an_error() {
        check_segment_range_past_end(RemoteConfig::Memory.build().unwrap()).await;
        let dir = tempfile::tempdir().unwrap();
        let config = RemoteConfig::Fs {
            root: dir.path().to_str().unwrap().to_owned(),
        };
        check_segment_range_past_end(config.build().unwrap()).await;
    }

    #[tokio::test]
    async fn segment_collision_memory() {
        check_segment_collision(RemoteConfig::Memory.build().unwrap()).await;
    }

    #[tokio::test]
    async fn segment_collision_fs() {
        let dir = tempfile::tempdir().unwrap();
        let config = RemoteConfig::Fs {
            root: dir.path().to_str().unwrap().to_owned(),
        };
        check_segment_collision(config.build().unwrap()).await;
    }

    #[tokio::test]
    async fn s3_segment_uses_one_conditional_put() {
        use std::sync::Mutex;

        struct ExpectPut(Arc<Mutex<Vec<u64>>>);
        impl HttpFetch for ExpectPut {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                assert_eq!(req.method(), http::Method::PUT);
                assert!(req.uri().query().is_none());
                assert_eq!(req.headers()[http::header::IF_NONE_MATCH], "*");
                let len = req.body().len() as u64;
                assert_eq!(req.headers()[http::header::CONTENT_LENGTH], len.to_string());
                self.0.lock().unwrap().push(len);
                Ok(http::Response::new(HttpBody::new(stream::empty(), Some(0))))
            }
        }
        let requests = Arc::new(Mutex::new(Vec::new()));
        let remote = s3_with_transport(ExpectPut(requests.clone()));
        let chunk = Bytes::from(vec![1; 5 * 1024 * 1024]);
        remote.put_segment(&SegmentId::random(), []).await.unwrap();
        remote
            .put_segment(&SegmentId::random(), [chunk.clone(), chunk.clone()])
            .await
            .unwrap();
        let limit = S3_SINGLE_PUT_LIMIT.min(usize::MAX as u64);
        // Reuse the same Bytes allocation to exercise the exact limit without
        // allocating a multi-gigabyte payload. The mock never flattens it.
        let at_limit = std::iter::repeat_n(chunk.clone(), (limit / chunk.len() as u64) as usize)
            .chain([chunk.slice(..(limit % chunk.len() as u64) as usize)]);
        remote
            .put_segment(&SegmentId::random(), at_limit.clone())
            .await
            .unwrap();
        let sid = SegmentId::random();
        let too_large = at_limit.chain([Bytes::from_static(b"x")]);
        assert!(matches!(remote.put_segment(&sid, too_large).await,
            Err(RemoteErr::SegmentTooLarge { sid: actual, size, .. }) if actual == sid && size == limit + 1));
        assert_eq!(*requests.lock().unwrap(), [0, 10 * 1024 * 1024, limit]);
    }
}
