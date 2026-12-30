//! The state-tree part of a signed commit. Only a first commit carries the
//! dependency list. Subsequent commits bind its digest and cannot extend it.
use bilrost::Message;
use bytes::Bytes;
use std::collections::HashSet;

use super::{Commit, CommitHash, LSN, LogId, PageCount, SegmentId};
use crate::core::state_tree::{FORMAT_FANOUT, Locator, Reference, Root, Segment};
use crate::trust::payload::{DecodedPayload, Op, Succession, SuccessionRef};

pub const VERSION: u32 = 1;
pub const MAX_DEPENDENCIES: usize = 4096;

#[derive(Clone, Debug, Message, PartialEq, Eq)]
pub struct Dependency {
    #[bilrost(1)]
    pub log: LogId,
    #[bilrost(2)]
    pub slot: LSN,
    #[bilrost(3)]
    pub hash: CommitHash,
}

#[derive(Clone, Debug, Message, PartialEq, Eq)]
pub struct Place {
    #[bilrost(tag(1), encoding(plainbytes))]
    pub placement: [u8; 32],
    #[bilrost(2)]
    pub log: LogId,
    #[bilrost(3)]
    pub slot: LSN,
    #[bilrost(4)]
    pub id: SegmentId,
    #[bilrost(5)]
    pub offset: u64,
    #[bilrost(6)]
    pub length: u32,
}

#[derive(Clone, Debug, Message, PartialEq, Eq)]
pub struct Manifest {
    #[bilrost(1)]
    pub id: SegmentId,
    #[bilrost(2)]
    pub size: u64,
}

#[derive(Clone, Debug, Message, PartialEq, Eq)]
pub struct State {
    #[bilrost(1)]
    pub version: u32,
    #[bilrost(tag(2), encoding(plainbytes))]
    pub content: [u8; 32],
    #[bilrost(3)]
    pub root: Option<Place>,
    #[bilrost(4)]
    pub segments: Vec<Manifest>,
    #[bilrost(5)]
    pub dependencies: Vec<Dependency>,
    #[bilrost(tag(6), encoding(plainbytes))]
    pub digest: [u8; 32],
    #[bilrost(7)]
    pub predecessor: Option<SuccessionRef>,
    #[bilrost(8)]
    pub successor_hash: Option<CommitHash>,
    #[bilrost(9)]
    pub repack: bool,
    #[bilrost(10)]
    pub closed: bool,
    #[bilrost(11)]
    pub receipt: Bytes,
}

pub fn dependency_digest(list: &[Dependency]) -> [u8; 32] {
    use zerocopy::IntoBytes;
    let mut h = blake3::Hasher::new_derive_key("graft state tree v1 dependencies");
    for dep in list {
        h.update(dep.log.as_bytes());
        h.update(&dep.slot.to_u64().to_be_bytes());
        h.update(&<[u8; 32]>::from(dep.hash.clone()));
    }
    h.finalize().into()
}

impl State {
    pub fn from_root(root: &Root, digest: [u8; 32]) -> Self {
        Self {
            version: VERSION,
            content: root.content.into(),
            digest,
            root: root.reference.as_ref().map(|r| Place {
                placement: r.placement.into(),
                log: r.locator.segment.log.clone(),
                slot: r.locator.segment.slot,
                id: r.locator.segment.id.clone(),
                offset: r.locator.offset,
                length: r.locator.length,
            }),
            segments: vec![],
            dependencies: vec![],
            predecessor: None,
            successor_hash: None,
            repack: false,
            closed: false,
            receipt: Bytes::new(),
        }
    }

    pub fn empty() -> Self {
        Self::from_root(
            &Root::empty(FORMAT_FANOUT, PageCount::ZERO),
            dependency_digest(&[]),
        )
    }

    pub fn root(&self, count: PageCount) -> Root {
        Root {
            fanout: FORMAT_FANOUT,
            count,
            content: self.content.into(),
            reference: self.root.as_ref().map(|r| Reference {
                placement: r.placement.into(),
                locator: Locator {
                    segment: Segment {
                        log: r.log.clone(),
                        slot: r.slot,
                        id: r.id.clone(),
                    },
                    offset: r.offset,
                    length: r.length,
                },
            }),
        }
    }

    pub fn inherited(&self, count: PageCount) -> Self {
        Self::from_root(&self.root(count), self.digest)
    }

    pub fn fork(source: &Commit, first: &State) -> Option<Self> {
        let tree = source.tree.as_ref()?;
        if tree.digest != dependency_digest(&first.dependencies)
            || first.dependencies.len() >= MAX_DEPENDENCIES
        {
            return None;
        }
        let mut state = tree.inherited(source.page_count);
        state.dependencies.push(Dependency {
            log: source.log.clone(),
            slot: source.lsn,
            hash: source.commit_hash.clone()?,
        });
        state.dependencies.extend_from_slice(&first.dependencies);
        state.digest = dependency_digest(&state.dependencies);
        Some(state)
    }

    pub(super) fn validate(&self, c: &Commit) -> Result<(), &'static str> {
        if self.version != VERSION
            || c.segment_idx.is_some()
            || !c.leaf_hashes.is_empty()
            || c.leaf_hashes_required
            || !c.checkpoints.is_empty()
            || c.retained.is_some()
        {
            return Err("wrong state-tree version or mixed commit formats");
        }
        let first = c.lsn == LSN::FIRST;
        if first != c.parent.is_none() || c.parent.as_ref().is_some_and(|h| !h.is_v2()) {
            return Err("invalid state-tree parent");
        }
        if first {
            self.validate_first(c)?;
        } else if !self.dependencies.is_empty()
            || self.predecessor.is_some()
            || !self.receipt.is_empty()
        {
            return Err("genesis fields on a later commit");
        }
        if (!c.trust.is_empty() || self.closed) && (!self.segments.is_empty() || self.repack)
            || self.closed && !c.trust.is_empty()
        {
            return Err("invalid state change on a metadata commit");
        }
        let mut ids = HashSet::new();
        for segment in &self.segments {
            if !ids.insert(&segment.id)
                || segment.size == 0
                || segment.size > crate::remote::S3_SINGLE_PUT_LIMIT
            {
                return Err("invalid segment manifest");
            }
        }
        if let Some(place) = &self.root {
            let end = place
                .offset
                .checked_add(u64::from(place.length))
                .ok_or("root range overflow")?;
            if c.page_count.is_empty()
                || place.length == 0
                || place.length > 8 * 1024 * 1024
                || place.log == c.log
                    && (place.slot > c.lsn
                        || place.slot == c.lsn
                            && !self
                                .segments
                                .iter()
                                .any(|s| s.id == place.id && end <= s.size))
            {
                return Err("invalid root locator");
            }
        } else if self.content != *FORMAT_FANOUT.empty_root(c.page_count).as_bytes() {
            return Err("incorrect empty root");
        }
        self.validate_link(c)
    }

    fn validate_first(&self, c: &Commit) -> Result<(), &'static str> {
        if c.trust.is_empty()
            || self.dependencies.len() > MAX_DEPENDENCIES
            || self.digest != dependency_digest(&self.dependencies)
        {
            return Err("invalid state-tree genesis");
        }
        let mut logs = HashSet::from([&c.log]);
        for dep in &self.dependencies {
            if !logs.insert(&dep.log) || !dep.hash.is_v2() {
                return Err("invalid log dependency");
            }
        }
        if self.dependencies.is_empty() && (!c.page_count.is_empty() || !self.receipt.is_empty())
            || self.root.as_ref().is_some_and(|r| {
                !self
                    .dependencies
                    .iter()
                    .any(|d| d.log == r.log && r.slot <= d.slot)
            })
        {
            return Err("invalid inherited root");
        }
        if let Some(link) = &self.predecessor {
            let predecessor = Succession::try_from(link.clone())?;
            let dep = self.dependencies.first().ok_or("missing source")?;
            if dep.log != predecessor.log
                || dep.slot != predecessor.through_lsn
                || <[u8; 32]>::from(dep.hash.clone()) != predecessor.through_hash
            {
                return Err("predecessor differs from source");
            }
        }
        Ok(())
    }

    fn validate_link(&self, c: &Commit) -> Result<(), &'static str> {
        let mut retirement = false;
        if !c.trust.is_empty() {
            match DecodedPayload::decode(&c.trust)? {
                DecodedPayload::Genesis { .. } if c.lsn == LSN::FIRST => (),
                DecodedPayload::Ops(ops) if c.lsn != LSN::FIRST => {
                    for op in ops {
                        match op {
                            Op::Succeed(_) => return Err("only genesis can name a predecessor"),
                            Op::Retire(link) => {
                                retirement = true;
                                if link.through_lsn.checked_next() != Some(c.lsn)
                                    || c.parent.clone().map(<[u8; 32]>::from)
                                        != Some(link.through_hash)
                                {
                                    return Err("retirement must name the immediate parent");
                                }
                            }
                            _ => (),
                        }
                    }
                }
                _ => return Err("misplaced genesis"),
            }
        }
        if retirement != self.successor_hash.is_some()
            || self.successor_hash.as_ref().is_some_and(|h| !h.is_v2())
        {
            return Err("missing or unexpected successor hash");
        }
        Ok(())
    }
}

impl Commit {
    pub(super) fn valid_tree_transition(&self, previous: Option<&Self>) -> bool {
        let Some(previous) = previous else {
            return true;
        };
        match (&previous.tree, &self.tree) {
            (None, None) => true,
            (Some(a), Some(b))
                if !a.closed && a.successor_hash.is_none() && a.digest == b.digest =>
            {
                if !self.trust.is_empty() || b.closed {
                    previous.page_count == self.page_count
                        && a.content == b.content
                        && a.root == b.root
                } else {
                    !b.repack
                        || previous.page_count == self.page_count
                            && a.content == b.content
                            && a.root != b.root
                }
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        remote::decode_and_validate_commit,
        trust::{
            alg::SigAlg,
            fixtures::{TestLog, key_without_secret, seal},
        },
    };

    fn signed(mut commit: Commit, state: State) -> Commit {
        commit.tree = Some(state);
        commit.leaf_hashes_required = false;
        seal(
            commit,
            SigAlg::DEFAULT,
            key_without_secret(1).key_id().unwrap(),
        )
    }

    fn genesis() -> Commit {
        let log = TestLog::new(LogId::random());
        signed(
            log.genesis(&log.genesis_record(vec![key_without_secret(1)])),
            State::empty(),
        )
    }

    #[test]
    fn signed_fields_and_transition() {
        let first = genesis();
        let mut commit = Commit::new(first.log.clone(), LSN::FIRST.next(), PageCount::ONE);
        commit.parent = first.commit_hash.clone();
        commit.trust_state = first.trust_state.clone();
        let mut state = State::from_root(
            &Root::empty(FORMAT_FANOUT, PageCount::ONE),
            dependency_digest(&[]),
        );
        state
            .segments
            .push(Manifest { id: SegmentId::random(), size: 999 });
        let commit = signed(commit, state);
        commit
            .verify_v2_chain(Some(&first.as_predecessor()))
            .unwrap();
        commit.verify_v2_hash().unwrap();
        assert_eq!(
            decode_and_validate_commit(commit.encode_to_bytes()).unwrap(),
            commit
        );
        let mut bad = commit.clone();
        bad.tree.as_mut().unwrap().segments[0].size += 1;
        assert!(bad.verify_v2_hash().is_err());
        let mut bad = commit.clone();
        bad.tree.as_mut().unwrap().digest[0] ^= 1;
        assert!(bad.verify_v2_chain(Some(&first)).is_err());
        let mut bad = commit.clone();
        bad.retained = Some(PageCount::ZERO);
        assert!(decode_and_validate_commit(bad.encode_to_bytes()).is_err());
        let mut bad = commit.clone();
        bad.tree.as_mut().unwrap().version += 1;
        assert!(decode_and_validate_commit(bad.encode_to_bytes()).is_err());
        let mut bad = first.clone();
        bad.page_count = PageCount::ONE;
        assert!(bad.verify_v2_structure().is_err());
    }

    #[test]
    fn dependency_budget() {
        let mut c = genesis();
        let hash = c.commit_hash.clone().unwrap();
        let dependency = || Dependency {
            log: LogId::random(),
            slot: LSN::FIRST.checked_add(u64::MAX - 2).unwrap(),
            hash: hash.clone(),
        };
        let tree = c.tree.as_mut().unwrap();
        tree.dependencies = (0..MAX_DEPENDENCIES).map(|_| dependency()).collect();
        tree.digest = dependency_digest(&tree.dependencies);
        let bytes = tree.encoded_len();
        eprintln!(
            "{} inherited logs occupy {bytes} bytes",
            tree.dependencies.len()
        );
        assert!(bytes < 320 * 1024);
        c.verify_v2_structure().unwrap();
        let tree = c.tree.as_mut().unwrap();
        tree.dependencies.push(dependency());
        tree.digest = dependency_digest(&tree.dependencies);
        assert!(c.verify_v2_structure().is_err());
    }

    #[test]
    fn genesis_depends_on_ordered_unique_logs() {
        let source = genesis();
        let mut fork = genesis();
        fork.tree = State::fork(&source, source.tree.as_ref().unwrap());
        fork.verify_v2_structure().unwrap();
        let mut nested = genesis();
        nested.tree = State::fork(&fork, fork.tree.as_ref().unwrap());
        nested.verify_v2_structure().unwrap();
        let tree = nested.tree.as_mut().unwrap();
        assert_eq!(tree.dependencies[0].log, fork.log);
        assert_eq!(tree.dependencies[1].log, source.log);
        tree.dependencies[1].log = fork.log;
        tree.digest = dependency_digest(&tree.dependencies);
        assert!(nested.verify_v2_structure().is_err());
    }
}
