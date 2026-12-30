use std::ops::{Deref, DerefMut, Range, RangeInclusive};

use bilrost::Message;
use bytes::Bytes;
use itertools::Itertools;
use splinter_rs::{Optimizable, PartitionRead, Splinter};
use thin_vec::ThinVec;

use crate::LogicalErr;
use crate::core::{
    LogId, PageCount, PageIdx, SegmentId,
    commit_hash::{
        CommitHash, CommitMetadata, compute_leaf_hash, compute_merkle_node, empty_merkle_root,
    },
    logref::LogRef,
    lsn::LSN,
    merkle,
    page::Page,
    pageset::PageSet,
};
use crate::derive_newtype_proxy;
use crate::remote::{
    MAX_COMMIT_CHECKPOINTS, MAX_COMMIT_FRAMES, MAX_COMMIT_PAGES,
    segment::{FRAME_MAX_BYTES, FRAME_MAX_PAGES, SEGMENT_READ_MAX_BYTES},
};

mod signed;
pub mod tree;

pub(crate) use signed::count;
pub use signed::{CommitSignature, MAX_TRUST_LEN, V2_PREIMAGE_LEN, v2_hash_of_preimage};

/// Entry size in the `LeafHashIndex`: 4 bytes for PageIdx (big-endian) + 32 bytes for hash.
pub(crate) const LEAF_HASH_ENTRY_SIZE: usize = 4 + 32;

/// A compact sorted index of per-page leaf hashes.
///
/// Stored as a flat byte buffer where each entry is 36 bytes:
/// 4 bytes (PageIdx in big-endian) + 32 bytes (BLAKE3 leaf hash).
/// Entries are sorted by PageIdx, enabling O(log n) lookup via binary search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeafHashIndex {
    /// Flat byte buffer: each entry is 4 bytes (pageidx BE) + 32 bytes (hash).
    data: Bytes,
}

impl LeafHashIndex {
    /// Builds a `LeafHashIndex` from a slice of (PageIdx, hash) pairs.
    ///
    /// The input entries must already be sorted by PageIdx (this is guaranteed
    /// when coming from `CommitHashBuilder` which enforces page ordering).
    pub fn new(entries: &[(PageIdx, [u8; 32])]) -> Self {
        if entries.is_empty() {
            return Self::default();
        }
        let mut buf = Vec::with_capacity(entries.len() * LEAF_HASH_ENTRY_SIZE);
        for (pageidx, hash) in entries {
            buf.extend_from_slice(&pageidx.to_u32().to_be_bytes());
            buf.extend_from_slice(hash);
        }
        Self { data: Bytes::from(buf) }
    }

    /// Looks up the leaf hash for the given page index using binary search.
    /// Returns `None` if the page index is not in the index.
    pub fn get(&self, pageidx: PageIdx) -> Option<[u8; 32]> {
        let n = self.len();
        if n == 0 {
            return None;
        }
        let target = pageidx.to_u32();
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let offset = mid * LEAF_HASH_ENTRY_SIZE;
            let entry_pageidx =
                u32::from_be_bytes(self.data[offset..offset + 4].try_into().unwrap());
            match entry_pageidx.cmp(&target) {
                std::cmp::Ordering::Equal => {
                    let hash_start = offset + 4;
                    let mut hash = [0u8; 32];
                    hash.copy_from_slice(&self.data[hash_start..hash_start + 32]);
                    return Some(hash);
                }
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    pub(crate) fn verify_page(
        &self,
        sid: &SegmentId,
        pageidx: PageIdx,
        page: &Page,
    ) -> Result<(), LogicalErr> {
        if self.is_empty() {
            return Ok(());
        }
        let expected = self
            .get(pageidx)
            .ok_or_else(|| LogicalErr::MissingLeafHash { sid: sid.clone(), pageidx })?;
        Self::verify_hash(sid, pageidx, page, expected)
    }

    pub(crate) fn verify_hash(
        sid: &SegmentId,
        pageidx: PageIdx,
        page: &Page,
        expected: [u8; 32],
    ) -> Result<(), LogicalErr> {
        let actual = compute_leaf_hash(pageidx, page);
        if expected != actual {
            return Err(LogicalErr::PageIntegrity {
                sid: sid.clone(),
                pageidx,
                expected,
                actual,
            });
        }
        Ok(())
    }

    /// Returns `true` if the index contains no entries.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the number of entries in the index.
    pub fn len(&self) -> usize {
        self.data.len() / LEAF_HASH_ENTRY_SIZE
    }

    /// Iterates over all (PageIdx, hash) entries in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (PageIdx, [u8; 32])> + '_ {
        (0..self.len()).map(move |i| {
            let offset = i * LEAF_HASH_ENTRY_SIZE;
            let pageidx_raw = u32::from_be_bytes(self.data[offset..offset + 4].try_into().unwrap());
            let pageidx = PageIdx::try_new(pageidx_raw).expect("valid PageIdx in LeafHashIndex");
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&self.data[offset + 4..offset + LEAF_HASH_ENTRY_SIZE]);
            (pageidx, hash)
        })
    }
}

derive_newtype_proxy!(
    newtype (LeafHashIndex)
    with empty value (LeafHashIndex::default())
    with proxy type (Bytes) and encoding (bilrost::encoding::General)
    with sample value ({
        LeafHashIndex::new(&[
            (PageIdx::try_new(1).unwrap(), [0xAA; 32]),
            (PageIdx::try_new(2).unwrap(), [0xBB; 32]),
        ])
    })
    into_proxy(&self) {
        self.data.clone()
    }
    from_proxy(&mut self, proxy) {
        if proxy.len() % LEAF_HASH_ENTRY_SIZE != 0 {
            return Err(bilrost::DecodeErrorKind::InvalidValue);
        }
        // Validate entries are strictly sorted by PageIdx. An unsorted index
        // would cause binary search to silently miss entries, bypassing
        // per-page integrity checks.
        let entry_count = proxy.len() / LEAF_HASH_ENTRY_SIZE;
        let mut prev_pidx = 0;
        for i in 0..entry_count {
            let offset = i * LEAF_HASH_ENTRY_SIZE;
            let pidx = u32::from_be_bytes([
                proxy[offset],
                proxy[offset + 1],
                proxy[offset + 2],
                proxy[offset + 3],
            ]);
            if pidx <= prev_pidx {
                return Err(bilrost::DecodeErrorKind::InvalidValue);
            }
            prev_pidx = pidx;
        }
        *self = LeafHashIndex { data: proxy };
        Ok(())
    }
);

/// A collection that keeps at most `N` entries while it is decoded and
/// notes whether more arrived, so a decode never builds more than `N`.
#[derive(Debug, Default)]
pub(crate) struct Capped<T, const N: usize> {
    items: Vec<T>,
    pub(crate) overflowed: bool,
}

impl<T, const N: usize> bilrost::encoding::ForOverwrite<(), Capped<T, N>> for () {
    fn for_overwrite() -> Capped<T, N> {
        Capped { items: Vec::new(), overflowed: false }
    }
}

impl<T, const N: usize> bilrost::encoding::EmptyState<(), Capped<T, N>> for () {
    fn is_empty(val: &Capped<T, N>) -> bool {
        val.items.is_empty() && !val.overflowed
    }

    fn clear(val: &mut Capped<T, N>) {
        val.items.clear();
        val.overflowed = false;
    }
}

impl<T, const N: usize> bilrost::encoding::Collection for Capped<T, N> {
    type Item = T;
    type RefIter<'a>
        = std::slice::Iter<'a, T>
    where
        T: 'a;
    type ReverseIter<'a>
        = std::iter::Rev<std::slice::Iter<'a, T>>
    where
        T: 'a;

    fn len(&self) -> usize {
        self.items.len()
    }

    fn iter(&self) -> Self::RefIter<'_> {
        self.items.iter()
    }

    fn reversed(&self) -> Self::ReverseIter<'_> {
        self.items.iter().rev()
    }

    fn insert(&mut self, item: T) -> Result<(), bilrost::DecodeErrorKind> {
        if self.items.len() < N {
            self.items.push(item);
        } else {
            self.overflowed = true;
        }
        Ok(())
    }
}

/// The repeated fields of an encoded `Commit`, read with capped
/// collections. Every other field is skipped as unknown.
#[derive(Message, Default)]
struct CommitShape {
    #[bilrost(1)]
    log: LogId,
    #[bilrost(2)]
    lsn: LSN,
    #[bilrost(5)]
    segment_idx: Option<SegmentIdxShape>,
    #[bilrost(tag(7), encoding(unpacked))]
    checkpoints: Capped<LSN, MAX_COMMIT_CHECKPOINTS>,
    #[bilrost(14)]
    tree: Option<TreeShape>,
}

#[derive(Message, Default)]
struct TreeShape {
    #[bilrost(tag(4), encoding(unpacked))]
    segments: Capped<Skipped, 4096>,
    #[bilrost(tag(5), encoding(unpacked))]
    dependencies: Capped<Skipped, { tree::MAX_DEPENDENCIES }>,
}

#[derive(Message, Default)]
struct SegmentIdxShape {
    #[bilrost(tag(3), encoding(unpacked))]
    frames: Capped<Skipped, MAX_COMMIT_FRAMES>,
}

/// A message with its fields skipped: decoding it builds nothing.
#[derive(Message, Default)]
pub(crate) struct Skipped {}

/// Checks the entry counts of an untrusted commit's repeated fields before
/// `Commit::decode` builds them.
///
/// An object within the size limit can encode millions of checkpoint LSNs
/// or empty frames in a few bytes each, and decoding builds every one of
/// them (16 bytes or more each) before `validate_untrusted` runs. This pass
/// decodes only the log, the LSN and the repeated fields, into collections
/// that keep at most their limit, so it allocates a bounded amount.
/// Returns the commit's identity and the reason when a limit is exceeded.
pub(crate) fn check_repeated_fields(
    bytes: Bytes,
) -> Result<Option<(LogRef, &'static str)>, bilrost::DecodeError> {
    use bilrost::OwnedMessage;
    let shape = CommitShape::decode(bytes)?;
    let reason = if shape.checkpoints.overflowed {
        "too many checkpoints"
    } else if shape.segment_idx.is_some_and(|idx| idx.frames.overflowed) {
        "too many frames"
    } else if shape
        .tree
        .is_some_and(|t| t.segments.overflowed || t.dependencies.overflowed)
    {
        "too many tree segments or dependencies"
    } else {
        return Ok(None);
    };
    Ok(Some((LogRef::new(shape.log, shape.lsn), reason)))
}

/// A Commit tracks which pages have changed in a volume at a particular point in time (LSN).
/// A commit's `SegmentIdx` may be omitted if only the Volume's `PageCount` has changed.
#[derive(Debug, Clone, Message, PartialEq, Eq, Default)]
#[bilrost(reserved_tags(6))]
pub struct Commit {
    /// The ID of the Log which this Commit is part of.
    #[bilrost(1)]
    pub log: LogId,

    /// The LSN of the Commit.
    #[bilrost(2)]
    pub lsn: LSN,

    /// The Volume's `PageCount` as of this Commit.
    #[bilrost(3)]
    pub page_count: PageCount,

    /// An optional `CommitHash` for this Commit.
    /// Always present on Commits uploaded to a remote Log.
    /// May be omitted on commits to a local Log.
    #[bilrost(4)]
    pub commit_hash: Option<CommitHash>,

    /// If this Commit contains any pages, `segment_idx` forms an index of those
    /// pages within associated Segments.
    #[bilrost(5)]
    pub segment_idx: Option<SegmentIdx>,

    /// Some commits are used to track the addition of new checkpoints. LSNs
    /// referred to by this field have been upgraded into Checkpoint Commits and
    /// should be re-fetched by clients.
    ///
    /// If this commit is a checkpoint, it will store its own LSN in this field.
    #[bilrost(7)]
    pub checkpoints: ThinVec<LSN>,

    /// Per-page leaf hashes for read-path integrity verification.
    /// Empty for legacy commits created before this feature was added.
    #[bilrost(8)]
    pub leaf_hashes: LeafHashIndex,

    /// Establishes the per-log Merkle requirement at this LSN, including
    /// for this commit. Readers remember the boundary across fetches.
    #[bilrost(9)]
    pub leaf_hashes_required: bool,

    /// In a signed commit, the hash of the commit before it, if that one has
    /// a hash.
    #[bilrost(10)]
    pub parent: Option<CommitHash>,

    /// In a signed commit that changes who may write to the log, an encoded
    /// [`TrustPayload`](crate::trust::payload::TrustPayload). Empty in every
    /// other commit.
    #[bilrost(11)]
    pub trust: Bytes,

    /// In a signed commit, the digest of the log's
    /// [`TrustState`](crate::trust::state::TrustState) after this commit.
    #[bilrost(12)]
    pub trust_state: Bytes,

    /// Present in signed commits only.
    #[bilrost(13)]
    pub signature: Option<CommitSignature>,
    #[bilrost(14)]
    pub tree: Option<tree::State>,
    /// Local only. Hide inherited pages above this count before applying writes.
    #[bilrost(15)]
    pub retained: Option<PageCount>,
}

impl Commit {
    /// Creates a new Commit for the given snapshot info
    pub fn new(log: LogId, lsn: LSN, page_count: PageCount) -> Self {
        Self {
            log,
            lsn,
            page_count,
            commit_hash: None,
            segment_idx: None,
            checkpoints: Default::default(),
            leaf_hashes: Default::default(),
            leaf_hashes_required: false,
            parent: None,
            trust: Bytes::new(),
            trust_state: Bytes::new(),
            signature: None,
            tree: None,
            retained: None,
        }
    }

    pub(crate) fn establishes_leaf_hash_boundary(&self) -> bool {
        self.leaf_hashes_required || !self.leaf_hashes.is_empty()
    }

    // Earlier writers emitted an empty segment for a page-count-only commit.
    pub(crate) fn nonempty_segment(&self) -> Option<&SegmentIdx> {
        self.segment_idx
            .as_ref()
            .filter(|idx| !idx.pageset.is_empty())
    }

    /// A page-count-only commit binds its metadata to the empty Merkle tree.
    pub(crate) fn check_required_leaf_hashes(
        &self,
        min_lsn: Option<LSN>,
    ) -> Result<(), LogicalErr> {
        if !self.leaf_hashes.is_empty() {
            return Ok(());
        }
        let Some(min_lsn) = min_lsn
            .filter(|&min| self.lsn >= min)
            .or(self.leaf_hashes_required.then_some(self.lsn))
        else {
            // Legacy commits may use a different hash scheme.
            return Ok(());
        };
        if self.nonempty_segment().is_some() {
            return Err(LogicalErr::MissingLeafHashes {
                log: self.log.clone(),
                lsn: self.lsn,
                min_lsn,
            });
        }
        self.check_hash(self.empty_merkle_hash())
    }

    /// Checks the structure of a commit decoded from remote bytes and
    /// rebuilds its page set from the entries actually read.
    ///
    /// The page set decoder validates only its outer structure, so every
    /// entry is read once here and the set is replaced with an owned copy.
    /// Later code can then rely on its cardinality, ordering and iteration
    /// agreeing with each other. The frame index must partition the page set
    /// with non-empty frames whose sizes sum without overflow.
    ///
    /// Callers at the remote boundary run this under `catch_unwind`, because
    /// the page set library can panic on a malformed encoding.
    ///
    /// The work done here is bounded by what a commit may describe, not by
    /// what its encoding claims: pages are counted as they are read, and the
    /// walk stops at `MAX_COMMIT_PAGES` pages or `FRAME_MAX_PAGES` pages in
    /// one frame. A compact page set can name billions of pages in a few
    /// bytes, so its encoded cardinality is never trusted.
    pub(crate) fn validate_untrusted(&mut self) -> Result<(), &'static str> {
        self.validate_untrusted_with(MAX_COMMIT_PAGES)
    }

    fn validate_untrusted_with(&mut self, max_pages: usize) -> Result<(), &'static str> {
        // The decoded index is a slice of the received object, which can be
        // far larger than the commit (an unknown field is skipped, not
        // rejected). A right-sized copy keeps only the index alive, so the
        // commit's encoded length is what it retains.
        if !self.leaf_hashes.is_empty() {
            self.leaf_hashes.data = Bytes::copy_from_slice(&self.leaf_hashes.data);
        }
        if self.retained.is_some() {
            return Err("local truncation in remote commit");
        }
        if self.tree.is_some() && !self.is_v2() {
            return Err("unsigned state tree");
        }
        self.validate_checkpoint_list()?;
        let pages = match self.segment_idx.as_mut() {
            Some(idx) => idx.rebuild_untrusted(max_pages)?,
            None => 0,
        };
        let pageset = self.segment_idx.as_ref().map(|idx| &idx.pageset);
        if let Some(last) = pageset.and_then(|set| set.last())
            && !self.page_count.contains(last)
        {
            return Err("page set extends beyond the page count");
        }
        if !self.leaf_hashes.is_empty() {
            if self.leaf_hashes.len() != pages {
                return Err("leaf index does not have one entry per page");
            }
            let pageset = pageset.ok_or("leaf index without pages")?;
            if !pageset
                .iter()
                .eq(self.leaf_hashes.iter().map(|(idx, _)| idx))
            {
                return Err("leaf index does not match the page set");
            }
        }
        // The pages are strictly increasing from 1 and at most `page_count`,
        // so `page_count` of them are exactly `1..=page_count`.
        if self.is_checkpoint() && pages != self.page_count.to_usize() {
            return Err("checkpoint does not contain every page");
        }
        self.validate_untrusted_signed_fields()
    }

    /// A checkpoint list names older LSNs once each, in order, and at most
    /// the commit's own LSN. Each entry costs a reader a re-fetch, so the list
    /// is short.
    fn validate_checkpoint_list(&self) -> Result<(), &'static str> {
        if self.checkpoints.len() > MAX_COMMIT_CHECKPOINTS {
            return Err("too many checkpoints");
        }
        if !self.checkpoints.iter().tuple_windows().all(|(a, b)| a < b) {
            return Err("checkpoints are not strictly increasing");
        }
        if self.checkpoints.last().is_some_and(|&lsn| lsn > self.lsn) {
            return Err("checkpoint after the commit");
        }
        Ok(())
    }

    pub(crate) fn verify_leaf_index(&self, min_lsn: Option<LSN>) -> Result<(), LogicalErr> {
        if self.leaf_hashes.is_empty() {
            return self.check_required_leaf_hashes(min_lsn);
        }
        self.check_hash(self.merkle_hash()?)
    }

    /// Checks that the hash of the commit binds its content, in the way of its
    /// format. `min_lsn` says from where on an unsigned commit must have leaf
    /// hashes; a signed one always has them. Does not check a signature.
    pub(crate) fn verify_binding(&self, min_lsn: Option<LSN>) -> Result<(), LogicalErr> {
        if self.is_v2() {
            self.verify_v2_standalone()
        } else {
            self.verify_leaf_index(min_lsn)
        }
    }

    /// The identity, page count and hash of this commit, which is all that the
    /// commit after it refers to.
    pub(crate) fn as_predecessor(&self) -> Self {
        Self {
            tree: self.tree.clone(),
            ..Self::new(self.log.clone(), self.lsn, self.page_count)
                .with_commit_hash(self.commit_hash.clone())
        }
    }

    /// Computes the Merkle commit hash for this commit's identity from its
    /// leaf index, after checking that the index matches the segment.
    fn merkle_hash(&self) -> Result<CommitHash, LogicalErr> {
        let invalid = || LogicalErr::InvalidMerkleCommit { commit: self.logref() };
        let count = self.nonempty_segment().ok_or_else(invalid)?.page_count();
        let root = self.leaf_root().ok_or_else(invalid)?;
        let metadata = CommitMetadata::new(self.log.clone(), self.lsn, self.page_count, count);
        Ok(CommitHash::from_root(metadata.as_bytes(), &root))
    }

    /// Computes the Merkle root over the leaf index, each leaf bound to its
    /// page index. Returns `None` if the index does not list exactly the
    /// pages of the segment. Compares no hash.
    pub(crate) fn leaf_root(&self) -> Option<[u8; 32]> {
        let Some(segment) = self.nonempty_segment() else {
            return self.leaf_hashes.is_empty().then(empty_merkle_root);
        };
        if segment.page_count().to_usize() != self.leaf_hashes.len() {
            return None;
        }
        // A push never includes pages beyond the commit's own page count.
        if segment
            .pageset
            .last()
            .is_some_and(|last| !self.page_count.contains(last))
        {
            return None;
        }
        // Walk the page set itself, not its stored cardinality: a decoded
        // set can iterate more pages than it counts. Every page must have
        // its leaf, in order, and none may be left over.
        let mut nodes = Vec::with_capacity(self.leaf_hashes.len());
        let mut pages = segment.pageset.iter();
        for (leaf_idx, hash) in self.leaf_hashes.iter() {
            if pages.next() != Some(leaf_idx) {
                return None;
            }
            nodes.push(compute_merkle_node(leaf_idx, &hash));
        }
        if pages.next().is_some() {
            return None;
        }
        merkle::root_in_place(nodes)
    }

    fn empty_merkle_hash(&self) -> CommitHash {
        CommitHash::empty(self.log.clone(), self.lsn, self.page_count)
    }

    /// Moves this commit to a new log and LSN, as a fork does.
    ///
    /// The commit hash covers the log and LSN, so a Merkle commit gets a new
    /// hash for its new identity. The leaf hashes do not depend on the
    /// identity and are kept. The commit is checked under its current identity
    /// first, so an invalid binding is never carried over. A commit that
    /// claims a Merkle binding (it has leaf hashes or is flagged as requiring
    /// them) must have a valid one. A commit without a Merkle binding (local
    /// or legacy) only changes its log and LSN.
    ///
    /// A signature covers the log too, so the copy of a signed commit is not
    /// signed: it becomes an ordinary Merkle commit with the same pages. The
    /// copy of a trust commit changes nothing.
    ///
    /// Checkpoint references use the source log's LSNs. Only the commit's own
    /// checkpoint status carries over.
    pub(crate) fn rebind(mut self, log: LogId, lsn: LSN) -> Result<Self, LogicalErr> {
        let bound = if self.is_v2() {
            self.verify_v2_standalone()?;
            self.parent = None;
            self.trust = Bytes::new();
            self.trust_state = Bytes::new();
            self.signature = None;
            true
        } else if !self.leaf_hashes.is_empty() {
            self.check_hash(self.merkle_hash()?)?;
            true
        } else if self.leaf_hashes_required {
            self.check_required_leaf_hashes(None)?;
            true
        } else {
            self.nonempty_segment().is_none() && self.commit_hash == Some(self.empty_merkle_hash())
        };
        let checkpoint = self.is_checkpoint();
        self.log = log;
        self.lsn = lsn;
        self.checkpoints = if checkpoint {
            ThinVec::from_iter([lsn])
        } else {
            ThinVec::new()
        };
        if bound {
            self.commit_hash = Some(if self.leaf_hashes.is_empty() {
                self.empty_merkle_hash()
            } else {
                self.merkle_hash()?
            });
            // Lets audit recheck a rebound page-count-only commit.
            self.leaf_hashes_required = true;
        }
        Ok(self)
    }

    /// The part of this commit that wrote `pages`, as a commit of another log
    /// whose volume has `page_count` pages.
    ///
    /// The caller has checked this commit, and has the pages: without frames
    /// they cannot be fetched. If this commit has leaf hashes, so does the
    /// excerpt.
    #[cfg(feature = "trust-changes")]
    pub(crate) fn excerpt(
        &self,
        pages: PageSet,
        to: LogRef,
        page_count: PageCount,
    ) -> Result<Self, LogicalErr> {
        let sid = self
            .segment_id()
            .ok_or_else(|| LogicalErr::InvalidMerkleCommit { commit: self.logref() })?;
        let mut leaves = Vec::new();
        for (pageidx, hash) in self.leaf_hashes.iter() {
            if pages.contains(pageidx) {
                leaves.push((pageidx, hash));
            }
        }
        let mut excerpt = Self::new(to.log, to.lsn, page_count)
            .with_segment_idx(Some(SegmentIdx::new(sid.clone(), pages)));
        if !leaves.is_empty() {
            excerpt.leaf_hashes = LeafHashIndex::new(&leaves);
            excerpt.leaf_hashes_required = true;
            // Fails unless there is a leaf hash for each page.
            excerpt.commit_hash = Some(excerpt.merkle_hash()?);
        }
        Ok(excerpt)
    }

    fn check_hash(&self, actual: CommitHash) -> Result<(), LogicalErr> {
        let expected = self
            .commit_hash
            .as_ref()
            .ok_or_else(|| LogicalErr::InvalidMerkleCommit { commit: self.logref() })?;
        if &actual != expected {
            return Err(LogicalErr::CommitHashMismatch {
                log: self.log.clone(),
                lsn: self.lsn,
                expected: expected.clone(),
                actual,
            });
        }
        Ok(())
    }

    pub fn with_log_id(self, log: LogId) -> Self {
        Self { log, ..self }
    }

    pub fn with_lsn(self, lsn: LSN) -> Self {
        Self { lsn, ..self }
    }

    pub fn with_commit_hash(self, commit_hash: Option<CommitHash>) -> Self {
        Self { commit_hash, ..self }
    }

    /// Sets the segment index for this commit.
    pub fn with_segment_idx(self, segment_idx: Option<SegmentIdx>) -> Self {
        Self { segment_idx, ..self }
    }

    /// Tracks the provided checkpoint LSNs in this commit.
    ///
    /// To mark this commit as a checkpoint, include this
    /// commit's LSN in the list.
    pub fn with_checkpoints(self, checkpoints: ThinVec<LSN>) -> Self {
        Self { checkpoints, ..self }
    }

    /// Sets the leaf hash index for read-path integrity verification.
    pub fn with_leaf_hashes(self, leaf_hashes: LeafHashIndex) -> Self {
        Self { leaf_hashes, ..self }
    }

    /// Sets whether leaf hashes are required for this and all subsequent commits.
    pub fn with_leaf_hashes_required(self, required: bool) -> Self {
        Self { leaf_hashes_required: required, ..self }
    }

    pub fn log(&self) -> &LogId {
        &self.log
    }

    pub fn lsn(&self) -> LSN {
        self.lsn
    }

    pub fn logref(&self) -> LogRef {
        LogRef::new(self.log.clone(), self.lsn)
    }

    pub fn page_count(&self) -> PageCount {
        self.page_count
    }

    pub fn commit_hash(&self) -> Option<&CommitHash> {
        self.commit_hash.as_ref()
    }

    pub fn segment_idx(&self) -> Option<&SegmentIdx> {
        self.segment_idx.as_ref()
    }

    pub fn segment_id(&self) -> Option<&SegmentId> {
        self.segment_idx().map(|idx| &idx.sid)
    }

    pub fn checkpoints(&self) -> &ThinVec<LSN> {
        &self.checkpoints
    }

    pub fn is_checkpoint(&self) -> bool {
        self.checkpoints.contains(&self.lsn)
    }
}

#[derive(Clone, Message, PartialEq, Eq)]
pub struct SegmentIdx {
    /// The Segment ID
    #[bilrost(1)]
    pub sid: SegmentId,

    /// The set of `PageIdxs` contained by this Segment.
    #[bilrost(2)]
    pub pageset: PageSet,

    /// An index of `SegmentFrameIdxs` contained by this Segment.
    /// Empty on local Segments which have not been encoded and uploaded to object storage.
    #[bilrost(3)]
    pub frames: ThinVec<SegmentFrameIdx>,
}

impl std::fmt::Debug for SegmentIdx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if f.alternate() {
            f.debug_struct("SegmentIdx")
                .field("sid", &self.sid)
                .field("frames", &self.frames)
                .field("pages", &self.pageset().iter().format(","))
                .finish()
        } else {
            f.debug_struct("SegmentIdx")
                .field("sid", &self.sid)
                .field("frames", &self.frames)
                .field("page_count", &self.pageset().cardinality())
                .finish()
        }
    }
}

impl SegmentIdx {
    pub fn new(sid: SegmentId, pageset: PageSet) -> Self {
        SegmentIdx { sid, pageset, frames: Default::default() }
    }

    pub fn with_frames(self, frames: ThinVec<SegmentFrameIdx>) -> Self {
        Self { frames, ..self }
    }

    pub fn sid(&self) -> &SegmentId {
        &self.sid
    }

    pub fn pageset(&self) -> &PageSet {
        &self.pageset
    }

    pub fn page_count(&self) -> PageCount {
        self.pageset.cardinality()
    }

    /// Frames spanning fewer page indexes than this are cut from the page
    /// set by intersection; wider ones by reading the set in order.
    const NARROW_FRAME_SPAN: u32 = 4096;

    pub fn iter_frames(
        &self,
        mut filter: impl FnMut(&RangeInclusive<PageIdx>) -> bool,
    ) -> impl Iterator<Item = SegmentRangeRef> {
        let first_page = self.pageset.iter().next().unwrap_or(PageIdx::FIRST);
        let mut walk = None;
        self.frames
            .iter()
            .scan((0u64, first_page), |(bytes_acc, pages_acc), frame| {
                let end = bytes_acc.saturating_add(frame.frame_size);
                let bytes = *bytes_acc..end;
                let pages = *pages_acc..=frame.last_pageidx;

                *bytes_acc = end;
                *pages_acc = frame.last_pageidx.saturating_next();

                Some((bytes, pages))
            })
            .filter(move |(_, pages)| filter(pages))
            .map(move |(bytes, pages)| {
                let pages = pages.start().to_u32()..=pages.end().to_u32();
                let span = pages.end() - pages.start();
                let pageset = if span < Self::NARROW_FRAME_SPAN {
                    // Costs time proportional to the span.
                    (Splinter::from(pages) & self.pageset.splinter()).into()
                } else {
                    // A remote controls the span (up to every page index),
                    // so a wide frame's pages are read from the set instead.
                    // One iterator serves all wide frames of this pass,
                    // which therefore reads the set at most once.
                    let walk = walk.get_or_insert_with(|| {
                        let iter: Box<dyn Iterator<Item = u32> + '_> =
                            Box::new(self.pageset.splinter().iter());
                        iter.peekable()
                    });
                    while walk.next_if(|value| value < pages.start()).is_some() {}
                    let mut values = Vec::new();
                    while let Some(value) = walk.next_if(|value| value <= pages.end()) {
                        values.push(value);
                    }
                    Splinter::from_iter(values).into()
                };
                SegmentRangeRef { sid: self.sid.clone(), bytes, pageset }
            })
    }

    /// Reads every page of an untrusted page set once, replaces the set with
    /// an owned copy, and checks the frame index against it. Returns the
    /// number of pages read.
    ///
    /// The frame index must partition the page set into non-empty frames of
    /// at most `FRAME_MAX_PAGES` pages and `FRAME_MAX_BYTES` bytes. The
    /// walk stops as soon as a page exceeds `max_pages` or a frame's limit,
    /// so its cost is bounded whatever the encoding claims.
    fn rebuild_untrusted(&mut self, max_pages: usize) -> Result<usize, &'static str> {
        let mut total = 0u64;
        let mut last = None;
        for frame in &self.frames {
            if frame.frame_size == 0 {
                return Err("empty frame");
            }
            // Frame sizes are outside the Merkle binding, and a page read
            // requests its whole frame.
            if frame.frame_size > FRAME_MAX_BYTES {
                return Err("frame is larger than a written frame");
            }
            total = total
                .checked_add(frame.frame_size)
                .ok_or("frame sizes overflow")?;
            if last.is_some_and(|last| frame.last_pageidx <= last) {
                return Err("frames are not strictly increasing");
            }
            last = Some(frame.last_pageidx);
        }

        // Collected and built in one step: inserting the pages one at a time
        // costs about 2 to 7 µs each (15 s for `MAX_COMMIT_PAGES` contiguous
        // pages, 51 s for as many sparse ones), building from the sorted
        // list about 0.13 µs.
        let mut values = Vec::new();
        let mut previous = 0u32;
        let mut count = 0usize;
        let mut frames = self.frames.iter().peekable();
        let mut frame_pages = 0usize;
        for value in self.pageset.splinter().iter() {
            if value <= previous {
                return Err("page set is not strictly increasing from 1");
            }
            previous = value;
            count += 1;
            if count > max_pages {
                return Err("page set is too large");
            }
            // Every page lies in a frame. This also rejects a segment with
            // pages and no frames at its first page: otherwise only
            // `max_pages` would limit the walk.
            while frames
                .peek()
                .is_some_and(|frame| frame.last_pageidx.to_u32() < value)
            {
                frames.next();
                frame_pages = 0;
            }
            if frames.peek().is_none() {
                return Err("frames do not cover the page set");
            }
            frame_pages += 1;
            if frame_pages > FRAME_MAX_PAGES.to_usize() {
                return Err("frame has too many pages");
            }
            values.push(value);
        }
        let mut owned = Splinter::from_iter(values);
        owned.optimize();
        self.pageset = PageSet::from(owned);

        if self.pageset.is_empty() {
            return if self.frames.is_empty() {
                Ok(0)
            } else {
                Err("frames without pages")
            };
        }
        for frame in &self.frames {
            if !self.pageset.contains(frame.last_pageidx) {
                return Err("frame ends on a page outside the page set");
            }
        }
        if last != self.pageset.last() {
            return Err("frames do not cover the page set");
        }
        Ok(count)
    }

    pub fn frame_for_pageidx(&self, pageidx: PageIdx) -> Option<SegmentRangeRef> {
        if !self.pageset.contains(pageidx) {
            return None;
        }
        self.iter_frames(|pages| pages.contains(&pageidx)).next()
    }
}

impl Deref for SegmentIdx {
    type Target = PageSet;

    fn deref(&self) -> &Self::Target {
        &self.pageset
    }
}

impl DerefMut for SegmentIdx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.pageset
    }
}

#[derive(Debug, Clone, Message, PartialEq, Eq, Default)]
pub struct SegmentFrameIdx {
    /// The length of the compressed frame in bytes.
    #[bilrost(1)]
    frame_size: u64,

    /// The last `PageIdx` contained by this `SegmentFrame`.
    #[bilrost(2)]
    last_pageidx: PageIdx,
}

impl SegmentFrameIdx {
    pub fn new(frame_size: u64, last_pageidx: PageIdx) -> Self {
        Self { frame_size, last_pageidx }
    }

    pub fn frame_size(&self) -> u64 {
        self.frame_size
    }

    pub fn last_pageidx(&self) -> PageIdx {
        self.last_pageidx
    }
}

/// A `SegmentRangeRef` contains the byte range and corresponding pages for a
/// subset of a segment. The subset must correspond to one or more entire
/// `SegmentFrames`.
#[derive(Clone, PartialEq, Eq)]
pub struct SegmentRangeRef {
    pub sid: SegmentId,
    pub bytes: Range<u64>,
    pub pageset: PageSet,
}

impl std::fmt::Debug for SegmentRangeRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentRangeRef")
            .field("sid", &self.sid)
            .field("bytes", &self.bytes)
            .field("pages", &self.pageset.cardinality())
            .finish()
    }
}

impl SegmentRangeRef {
    /// The size of the frame in bytes
    pub fn size(&self) -> u64 {
        self.bytes.end - self.bytes.start
    }

    /// Attempt to coalesce two frame refs together.
    /// Returns the two frame refs unmodified if coalescing is impossible,
    /// including when the result would exceed `SEGMENT_READ_MAX_BYTES`.
    #[allow(clippy::result_large_err)]
    pub fn coalesce(self, other: Self) -> Result<Self, (Self, Self)> {
        if self.sid != other.sid
            || self.size().saturating_add(other.size()) > SEGMENT_READ_MAX_BYTES
        {
            return Err((self, other));
        }

        let (left, right) = if self.bytes.end == other.bytes.start {
            (self, other)
        } else if other.bytes.end == self.bytes.start {
            (other, self)
        } else {
            return Err((self, other));
        };

        let left_splinter: Splinter = left.pageset.into();
        let right_splinter: Splinter = right.pageset.into();
        Ok(Self {
            sid: left.sid,
            bytes: left.bytes.start..right.bytes.end,
            pageset: (left_splinter | right_splinter).into(),
        })
    }
}

/// Counts the bytes allocated on the current thread, so a test can measure
/// what a decode builds without allocating gigabytes.
#[cfg(test)]
pub(crate) mod test_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static CURRENT: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    struct Counting;

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    fn add(delta: isize) {
        let _ = CURRENT.try_with(|current| {
            let now = current.get() + delta;
            current.set(now);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
        });
    }

    // SAFETY: every call is forwarded unchanged to `System`; the counters
    // are const-initialised thread locals without destructors, which an
    // allocator may use.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            add(layout.size() as isize);
            // SAFETY: the caller's contract is passed on to `System`.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            add(layout.size() as isize);
            // SAFETY: the caller's contract is passed on to `System`.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            add(-(layout.size() as isize));
            // SAFETY: the caller's contract is passed on to `System`.
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            add(new_size as isize - layout.size() as isize);
            // SAFETY: the caller's contract is passed on to `System`.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    /// Runs `f` and returns its result with the most bytes allocated on this
    /// thread at any point during it, beyond what was allocated before.
    pub(crate) fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
        let start = CURRENT.with(Cell::get);
        PEAK.with(|peak| peak.set(start));
        let result = f();
        let peak = PEAK.with(Cell::get);
        (result, (peak - start).max(0) as usize)
    }
}

#[cfg(test)]
mod tests {
    use crate::pageidx;
    use test_log::test;

    use super::*;

    fn one_page_commit(frame_size: u64) -> Commit {
        let frames = [SegmentFrameIdx::new(frame_size, pageidx!(1))]
            .into_iter()
            .collect();
        Commit::new(LogId::random(), LSN::FIRST, PageCount::new(1)).with_segment_idx(Some(
            SegmentIdx::new(
                SegmentId::random(),
                PageSet::from_range(pageidx!(1)..=pageidx!(1)),
            )
            .with_frames(frames),
        ))
    }

    /// A frame names the bytes one page read requests. Its size is outside
    /// the Merkle binding, so validation bounds it by what a writer produces.
    #[test]
    fn frame_larger_than_any_written_frame_rejected() {
        one_page_commit(FRAME_MAX_BYTES)
            .validate_untrusted()
            .unwrap();
        for size in [FRAME_MAX_BYTES + 1, 4 << 30] {
            assert_eq!(
                one_page_commit(size).validate_untrusted(),
                Err("frame is larger than a written frame"),
                "{size} byte frame"
            );
        }
    }

    /// Coalescing adjacent frames stops before a read exceeds
    /// `SEGMENT_READ_MAX_BYTES`.
    #[test]
    fn coalesced_read_is_bounded() {
        let sid = SegmentId::random();
        let range = |bytes: Range<u64>, page: u32| SegmentRangeRef {
            sid: sid.clone(),
            bytes,
            pageset: PageSet::from_range(
                PageIdx::try_new(page).unwrap()..=PageIdx::try_new(page).unwrap(),
            ),
        };
        let half = SEGMENT_READ_MAX_BYTES / 2;
        let fits = range(0..half, 1).coalesce(range(half..SEGMENT_READ_MAX_BYTES, 2));
        assert_eq!(fits.unwrap().size(), SEGMENT_READ_MAX_BYTES);
        let over = range(0..half, 1).coalesce(range(half..SEGMENT_READ_MAX_BYTES + 1, 2));
        assert!(over.is_err());
    }

    /// A decoded leaf index is a slice of the received object. A small
    /// commit padded with an unknown field must not keep the padding alive,
    /// since fetch charges only the commit's encoded length.
    #[test]
    fn validated_leaf_index_does_not_retain_the_received_object() {
        use bilrost::OwnedMessage;
        #[derive(Message)]
        struct Padding {
            #[bilrost(100)]
            pad: Bytes,
        }
        let commit =
            one_page_commit(1).with_leaf_hashes(LeafHashIndex::new(&[(pageidx!(1), [7; 32])]));
        let mut buf = commit.encode_to_vec();
        Padding { pad: Bytes::from(vec![0u8; 1 << 20]) }
            .encode(&mut buf)
            .unwrap();
        let received = Bytes::from(buf);
        let mut decoded = Commit::decode(received.clone()).expect("unknown fields are skipped");
        assert_eq!(decoded, commit);
        decoded.validate_untrusted().unwrap();
        let object = received.as_ptr_range();
        assert!(
            !object.contains(&decoded.leaf_hashes.data.as_ptr()),
            "the leaf index still points into the received object"
        );
        assert_eq!(decoded, commit);
    }

    #[test]
    fn leaf_index_rejects_page_zero() {
        use bilrost::OwnedMessage;
        let commit = Commit::default().with_leaf_hashes(LeafHashIndex {
            data: Bytes::from_static(&[0; LEAF_HASH_ENTRY_SIZE]),
        });
        assert!(Commit::decode(commit.encode_to_bytes()).is_err());
    }

    #[test]
    fn untrusted_page_limit_counts_pages_read() {
        let pageset = PageSet::from_range(pageidx!(1)..=pageidx!(200));
        let frames = (64..=200)
            .step_by(64)
            .chain([200])
            .map(|last| SegmentFrameIdx::new(1, PageIdx::try_new(last).unwrap()))
            .collect();
        let mut commit = Commit::new(LogId::random(), LSN::FIRST, PageCount::new(200))
            .with_segment_idx(Some(
                SegmentIdx::new(SegmentId::random(), pageset).with_frames(frames),
            ));
        commit.clone().validate_untrusted_with(200).unwrap();
        assert_eq!(
            commit.validate_untrusted_with(199),
            Err("page set is too large")
        );
    }

    #[test]
    fn test_frame_for_pageidx() {
        let pageset = PageSet::from_range(pageidx!(5)..=pageidx!(25));
        let mut frames = ThinVec::new();
        frames.push(SegmentFrameIdx {
            frame_size: 100,
            last_pageidx: pageidx!(10),
        });
        frames.push(SegmentFrameIdx {
            frame_size: 200,
            last_pageidx: pageidx!(20),
        });
        frames.push(SegmentFrameIdx {
            frame_size: 150,
            last_pageidx: pageidx!(25),
        });

        let sid = SegmentId::random();
        let segment_idx = SegmentIdx { sid: sid.clone(), pageset, frames };

        let tests = [
            (pageidx!(4), None),
            (
                pageidx!(5),
                Some(SegmentRangeRef {
                    sid: sid.clone(),
                    bytes: 0..100,
                    pageset: PageSet::from_range(pageidx!(5)..=pageidx!(10)),
                }),
            ),
            (
                pageidx!(10),
                Some(SegmentRangeRef {
                    sid: sid.clone(),
                    bytes: 0..100,
                    pageset: PageSet::from_range(pageidx!(5)..=pageidx!(10)),
                }),
            ),
            (
                pageidx!(11),
                Some(SegmentRangeRef {
                    sid: sid.clone(),
                    bytes: 100..300,
                    pageset: PageSet::from_range(pageidx!(11)..=pageidx!(20)),
                }),
            ),
            (
                pageidx!(20),
                Some(SegmentRangeRef {
                    sid: sid.clone(),
                    bytes: 100..300,
                    pageset: PageSet::from_range(pageidx!(11)..=pageidx!(20)),
                }),
            ),
            (
                pageidx!(25),
                Some(SegmentRangeRef {
                    sid: sid.clone(),
                    bytes: 300..450,
                    pageset: PageSet::from_range(pageidx!(21)..=pageidx!(25)),
                }),
            ),
            (pageidx!(26), None),
        ];

        for (pageidx, expected) in tests {
            assert_eq!(
                segment_idx.frame_for_pageidx(pageidx),
                expected,
                "wrong frame for pageidx {pageidx}"
            );
        }
    }

    #[test]
    fn test_frame_for_pageidx_empty_frames() {
        let segment_idx = SegmentIdx {
            sid: SegmentId::random(),
            pageset: PageSet::EMPTY,
            frames: ThinVec::new(),
        };

        let result = segment_idx.frame_for_pageidx(pageidx!(1));
        assert!(result.is_none());
    }

    #[test]
    fn test_segment_range_ref_coalesce_adjacent() {
        let sid = SegmentId::random();
        // Test coalescing two adjacent ranges (first before second)
        let frame1 = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 0..100,
            pageset: PageSet::from_range(pageidx!(5)..=pageidx!(10)),
        };
        let frame2 = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 100..200,
            pageset: PageSet::from_range(pageidx!(11)..=pageidx!(20)),
        };

        let result = frame1.clone().coalesce(frame2.clone()).unwrap();
        assert_eq!(result.bytes, 0..200);
        assert_eq!(
            result.pageset,
            PageSet::from_range(pageidx!(5)..=pageidx!(20))
        );

        // Test coalescing in reverse order (second before first)
        let result = frame2.coalesce(frame1).unwrap();
        assert_eq!(result.bytes, 0..200);
        assert_eq!(
            result.pageset,
            PageSet::from_range(pageidx!(5)..=pageidx!(20))
        );
    }

    #[test]
    fn test_segment_range_ref_coalesce_non_adjacent() {
        let sid = SegmentId::random();
        // Test that non-adjacent ranges cannot be coalesced
        let frame1 = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 0..100,
            pageset: PageSet::from_range(pageidx!(5)..=pageidx!(10)),
        };
        let frame2 = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 150..250,
            pageset: PageSet::from_range(pageidx!(20)..=pageidx!(30)),
        };

        let result = frame1.clone().coalesce(frame2.clone());
        assert!(result.is_err());
        let (f1, f2) = result.unwrap_err();
        assert_eq!(f1, frame1);
        assert_eq!(f2, frame2);
    }

    #[test]
    fn test_segment_range_ref_coalesce_diff_segment() {
        // Test that adjacent ranges from different segments don't combine
        let frame1 = SegmentRangeRef {
            sid: SegmentId::random(),
            bytes: 0..100,
            pageset: PageSet::from_range(pageidx!(5)..=pageidx!(10)),
        };
        let frame2 = SegmentRangeRef {
            sid: SegmentId::random(),
            bytes: 100..200,
            pageset: PageSet::from_range(pageidx!(11)..=pageidx!(20)),
        };

        let result = frame1.clone().coalesce(frame2.clone());
        assert!(result.is_err());
        let (f1, f2) = result.unwrap_err();
        assert_eq!(f1, frame1);
        assert_eq!(f2, frame2);
    }

    #[test]
    fn test_iter_frames_no_filter() {
        let pageset = PageSet::from_range(pageidx!(5)..=pageidx!(25));
        let mut frames = ThinVec::new();
        frames.push(SegmentFrameIdx {
            frame_size: 100,
            last_pageidx: pageidx!(10),
        });
        frames.push(SegmentFrameIdx {
            frame_size: 200,
            last_pageidx: pageidx!(20),
        });
        frames.push(SegmentFrameIdx {
            frame_size: 150,
            last_pageidx: pageidx!(25),
        });

        let segment_idx = SegmentIdx {
            sid: SegmentId::random(),
            pageset,
            frames,
        };

        // Collect all frames
        let all_frames: Vec<_> = segment_idx.iter_frames(|_| true).collect();
        assert_eq!(all_frames.len(), 3);

        assert_eq!(all_frames[0].bytes, 0..100);
        assert_eq!(
            all_frames[0].pageset,
            PageSet::from_range(pageidx!(5)..=pageidx!(10))
        );

        assert_eq!(all_frames[1].bytes, 100..300);
        assert_eq!(
            all_frames[1].pageset,
            PageSet::from_range(pageidx!(11)..=pageidx!(20))
        );

        assert_eq!(all_frames[2].bytes, 300..450);
        assert_eq!(
            all_frames[2].pageset,
            PageSet::from_range(pageidx!(21)..=pageidx!(25))
        );
    }

    #[test]
    fn test_iter_frames_with_filter() {
        let pageset = PageSet::from_range(pageidx!(5)..=pageidx!(25));
        let mut frames = ThinVec::new();
        frames.push(SegmentFrameIdx {
            frame_size: 100,
            last_pageidx: pageidx!(10),
        });
        frames.push(SegmentFrameIdx {
            frame_size: 200,
            last_pageidx: pageidx!(20),
        });
        frames.push(SegmentFrameIdx {
            frame_size: 150,
            last_pageidx: pageidx!(25),
        });

        let segment_idx = SegmentIdx {
            sid: SegmentId::random(),
            pageset,
            frames,
        };

        // Filter for frames containing page 15
        let filtered_frames: Vec<_> = segment_idx
            .iter_frames(|pages| pages.contains(&pageidx!(15)))
            .collect();
        assert_eq!(filtered_frames.len(), 1);
        assert_eq!(filtered_frames[0].bytes, 100..300);
        assert_eq!(
            filtered_frames[0].pageset,
            PageSet::from_range(pageidx!(11)..=pageidx!(20))
        );
    }

    #[test]
    fn test_iter_frames_empty() {
        let segment_idx = SegmentIdx {
            sid: SegmentId::random(),
            pageset: PageSet::EMPTY,
            frames: ThinVec::new(),
        };

        let frames: Vec<_> = segment_idx.iter_frames(|_| true).collect();
        assert_eq!(frames.len(), 0);
    }
    /// Found by fuzzing: looking up a frame cost time proportional to the
    /// page indexes the frame spans (99 s in a release build for this one).
    #[test]
    fn frame_lookup_on_wide_frame_is_fast() {
        let mut pageset = PageSet::EMPTY;
        for pageidx in [PageIdx::FIRST, pageidx!(70000), PageIdx::LAST] {
            pageset.insert(pageidx);
        }
        let mut frames = ThinVec::new();
        frames.push(SegmentFrameIdx {
            frame_size: 100,
            last_pageidx: PageIdx::LAST,
        });
        let segment_idx = SegmentIdx {
            sid: SegmentId::random(),
            pageset: pageset.clone(),
            frames,
        };

        let start = std::time::Instant::now();
        let frame = segment_idx.frame_for_pageidx(pageidx!(70000)).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(frame.pageset, pageset);
        assert_eq!(frame.bytes, 0..100);
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "took {elapsed:?}"
        );
    }

    /// Wide and narrow frames in one index give the same result as cutting
    /// each frame's range out of the page set, in one pass or one by one.
    #[test]
    fn wide_and_narrow_frames_partition_the_page_set() {
        let mut pageset = PageSet::EMPTY;
        let mut frames = ThinVec::new();
        let mut next = 1u32;
        for (count, step) in [
            (64u32, 1u32),
            (64, 100),
            (3, 1),
            (64, 70_000),
            (10, 1),
            (2, 5000),
        ] {
            let mut last = next;
            for _ in 0..count {
                last = next;
                pageset.insert(PageIdx::try_from(next).unwrap());
                next += step;
            }
            frames.push(SegmentFrameIdx {
                frame_size: 10,
                last_pageidx: PageIdx::try_from(last).unwrap(),
            });
        }
        let idx = SegmentIdx {
            sid: SegmentId::random(),
            pageset: pageset.clone(),
            frames,
        };

        let all: Vec<_> = idx.iter_frames(|_| true).collect();
        assert_eq!(all.len(), 6);
        let mut seen = PageSet::EMPTY;
        let mut total = 0;
        for (frame, count) in all.iter().zip([64usize, 64, 3, 64, 10, 2]) {
            assert_eq!(frame.pageset.cardinality().to_usize(), count);
            total += count;
            for pageidx in frame.pageset.iter() {
                assert!(seen.insert(pageidx), "page in two frames");
                assert_eq!(idx.frame_for_pageidx(pageidx).as_ref(), Some(frame));
            }
        }
        assert_eq!(total, pageset.cardinality().to_usize());
        assert_eq!(seen, pageset);

        // Selecting only some frames skips the others' pages.
        let some: Vec<_> = idx
            .iter_frames(|pages| pages.contains(all[3].pageset.first().as_ref().unwrap()))
            .chain(
                idx.iter_frames(|pages| pages.contains(all[5].pageset.first().as_ref().unwrap())),
            )
            .collect();
        assert_eq!(some, vec![all[3].clone(), all[5].clone()]);
    }
}
