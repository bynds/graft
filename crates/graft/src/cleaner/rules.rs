//! What must hold before the segments of a log are deleted.
//!
//! Everything that is read here comes from a remote that others write to. The
//! commits are fetched and verified by a [`Runtime`] with an empty store, set to
//! use signed logs only, as any client would. What it has verified is what
//! counts. Listings only ever speak against a deletion.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use super::{CleanErr, Cleaner, Deletion, Run, SharedIndex, keys::signer_id};
use crate::{
    GraftErr, LogicalErr,
    core::{
        LogId, PageIdx, SegmentId, commit::Commit, compute_leaf_hash, logref::LogRef, lsn::LSN,
        page::Page, pageset::PageSet,
    },
    local::fjall_storage::FjallStorage,
    remote::{
        ObjectErrorKind, RemoteErr,
        cleaner_store::{ObjectTimes, commit_key, log_dir, segment_key},
    },
    rt::runtime::{Runtime, RuntimeBuilder},
    snapshot::Snapshot,
    trust::{
        key::KeyId,
        payload::{DecodedPayload, Op, Succession},
        state::TrustState,
    },
};

/// Why a log was left alone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Kept {
    #[error("this is not the directory of a log")]
    NotALog,

    #[error("in use: its newest commit does not retire it")]
    NotRetired,

    #[error(
        "an old version of this program has deleted it, or has begun to, with its commits. This \
         one does nothing about that"
    )]
    OldVersion,

    #[error(
        "its commit at LSN {lsn} has pages without a hash. Clients that still use it could not tell \
         the segment from another one that someone puts in its place"
    )]
    NoPageHashes { lsn: LSN },

    #[error("there is an object that does not belong to a log: {key}")]
    UnexpectedObject { key: String },

    #[error("its newest commit cannot be read: {reason}")]
    UnreadableHead { reason: String },

    #[error("it says that it was retired, but it cannot be verified: {reason}")]
    Unverified { reason: String },

    #[error("it was retired with key {}, which is not a trusted one", show(signer))]
    UntrustedRetirement { signer: Option<KeyId> },

    #[error(
        "it continues log {predecessor}, which has to be cleaned first: that needs the data of \
         this one"
    )]
    PredecessorExists { predecessor: LogId },

    #[error(
        "it was retired too recently: {} ago by the clock of the store, and it is to stay for {}",
        age.map_or_else(|| "less than nothing".into(), days),
        days(*grace)
    )]
    TooRecent {
        age: Option<Duration>,
        grace: Duration,
    },

    #[error("its successor {successor} cannot be verified: {reason}")]
    SuccessorUnverified { successor: LogId, reason: String },

    #[error("its successor {successor} does not say that it continues this log from there")]
    SuccessorMismatch { successor: LogId },

    #[error(
        "the commit with which {successor} continues it is signed with key {}, which is not a \
         trusted one",
        show(signer)
    )]
    UntrustedSuccession {
        successor: LogId,
        signer: Option<KeyId>,
    },

    #[error("its successor {successor} does not have the same content: {reason}")]
    ContentDiffers { successor: LogId, reason: String },

    #[error("the data of its successor {successor} is not complete: {reason}")]
    SuccessorData { successor: LogId, reason: String },

    #[error("its segment {segment} is also named by the object {key} of log {log}")]
    SharedSegment {
        segment: SegmentId,
        log: LogId,
        key: String,
    },

    #[error(
        "the store does not list {missing} of its commits, although they are there. So it cannot be \
         relied on to list those of the other logs"
    )]
    ListingIncomplete { missing: usize },

    #[error("the limit for this run is reached; a later run will look at it")]
    Limit,
}

fn show(key: &Option<KeyId>) -> String {
    key.map_or_else(|| "(none)".into(), |key| key.to_string())
}

fn days(duration: Duration) -> String {
    let hours = duration.as_secs() / 3600;
    match (hours / 24, hours % 24) {
        (0, 0) => format!("{} s", duration.as_secs()),
        (days, hours) => format!("{days} d {hours} h"),
    }
}

/// Why the examination of a log ended early.
enum Stop {
    Kept(Kept),
    Failed(CleanErr),
}

impl From<Kept> for Stop {
    fn from(kept: Kept) -> Self {
        Self::Kept(kept)
    }
}

impl<E: Into<CleanErr>> From<E> for Stop {
    fn from(err: E) -> Self {
        Self::Failed(err.into())
    }
}

type Checked<T> = Result<T, Stop>;

/// A deletion that is allowed, and the segments to delete.
type Allowed = (Deletion, Vec<SegmentId>);

/// Turns an error into the reason `kept` makes of it if what was read is wrong,
/// as opposed to a read that failed.
fn wrong_data(err: impl Into<GraftErr>, kept: impl FnOnce(String) -> Kept) -> Stop {
    let err = err.into();
    let is_wrong = match &err {
        GraftErr::Logical(LogicalErr::RuntimeShutDown | LogicalErr::BlockingCallInsideRuntime) => {
            false
        }
        GraftErr::Logical(_) => true,
        GraftErr::Remote(RemoteErr::ObjectStore(err)) => err.kind() == ObjectErrorKind::NotFound,
        GraftErr::Remote(err) => err.is_invalid_data(),
        GraftErr::Storage(_) | GraftErr::Sign(_) => false,
    };
    if is_wrong {
        kept(err.to_string()).into()
    } else {
        Stop::Failed(err.into())
    }
}

/// A log whose commits were all fetched and verified.
struct Verified {
    log: LogId,
    head: LSN,
    state: TrustState,
}

/// A client with an empty store of its own.
struct Scratch(Runtime);

impl Run<'_> {
    /// Decides whether `log` may be deleted. `None` if there is nothing of it.
    pub(super) fn examine(
        &mut self,
        log: &LogId,
        logs: &[LogId],
    ) -> Result<Option<Result<Allowed, Kept>>, CleanErr> {
        match self.check(log, logs) {
            Ok(allowed) => Ok(allowed.map(Ok)),
            Err(Stop::Kept(kept)) => Ok(Some(Err(kept))),
            Err(Stop::Failed(err)) => Err(err),
        }
    }

    fn check(&mut self, log: &LogId, logs: &[LogId]) -> Checked<Option<Allowed>> {
        let cleaner = self.cleaner;
        let keys = cleaner.wait(cleaner.store.list_keys(&log_dir(log)))?;
        if keys.is_empty() {
            return Ok(None);
        }
        cleaner.check_claims_retirement(log, &keys)?;
        if self.limit_reached() {
            return Err(Kept::Limit.into());
        }

        let scratch = cleaner.scratch()?;
        let retired = scratch.verify_claimed(cleaner, log)?;
        let successor = cleaner.check_retirement(&scratch, &retired)?;
        self.check_predecessor(&retired)?;
        cleaner.check_grace(&retired)?;

        let listed = |lsn: &LSN| keys.contains(&commit_key(log, *lsn));
        let missing = lsns(retired.head).filter(|lsn| !listed(lsn)).count();
        if missing > 0 {
            return Err(Kept::ListingIncomplete { missing }.into());
        }

        let next = scratch.verify_successor(&retired, &successor)?;
        cleaner.check_succession(&scratch, &retired, &successor, &next)?;
        scratch.check_page_hashes(&retired)?;
        let segments = scratch.segments(&retired)?;
        scratch.check_disjoint(&segments, &next)?;
        scratch.check_same_content(&successor, &next)?;
        cleaner.check_data(&scratch, &next)?;
        if !cleaner.config.skip_shared_check {
            self.check_shared(log, &segments, logs)?;
        }

        let deletion = Deletion {
            successor: successor.log,
            signer: cleaner.retired_by(&scratch, &retired)?,
            segments: segments.len(),
            commits: retired.head.to_u64(),
        };
        Ok(Some((deletion, segments)))
    }

    /// The log that this one continues has to go first. That is only allowed as long
    /// as this one has all the data. If the other can never go, it is not waited for.
    ///
    /// This also means that logs that continue each other in a circle all stay.
    fn check_predecessor(&self, retired: &Verified) -> Checked<()> {
        if let Some(continued) = &retired.state.succeeds {
            let predecessor = continued.log.log.clone();
            let is_settled = self.settled.contains(&predecessor)
                || self.records.cleaned.contains(&predecessor)
                || self.records.old.contains(&predecessor);
            if !is_settled && self.cleaner.log_exists(&predecessor)? {
                return Err(Kept::PredecessorExists { predecessor }.into());
            }
        }
        Ok(())
    }

    /// No other log may name a segment of this one. Graft never shares segments
    /// between logs, but whoever could write to the log could name the segment
    /// of another one in it, and have the cleaner delete that.
    fn check_shared(&mut self, log: &LogId, segments: &[SegmentId], logs: &[LogId]) -> Checked<()> {
        if self.shared.is_none() {
            self.shared = Some(self.cleaner.index_segments(logs)?);
        }
        let index = self.shared.as_ref().expect("it was just made");
        for segment in segments {
            let Some((first, second)) = index.get(segment) else {
                continue;
            };
            if let Some(other) = [Some(first), second.as_ref()]
                .into_iter()
                .flatten()
                .find(|other| other.log != *log)
            {
                return Err(shared(segment, other).into());
            }
        }
        Ok(())
    }
}

impl Cleaner {
    /// Looks at the names of the objects and at the newest commit, and leaves
    /// the log alone if it does not even claim to be retired. Most logs end
    /// here. Nothing is verified yet.
    fn check_claims_retirement(&self, log: &LogId, keys: &BTreeSet<String>) -> Checked<()> {
        let mut head = None;
        for key in keys {
            let lsn =
                parse_commit_key(log, key).ok_or(Kept::UnexpectedObject { key: key.clone() })?;
            head = head.max(Some(lsn));
        }
        let unreadable = |reason| Kept::UnreadableHead { reason };
        let Some(head) = head else {
            return Err(Kept::NotRetired.into());
        };
        let commit = self
            .wait(self.remote.get_commit(log, head))
            .map_err(|err| wrong_data(err, unreadable))?
            .ok_or_else(|| unreadable("it is gone".into()))?;
        if retirement_of(&commit).is_none() {
            return Err(Kept::NotRetired.into());
        }
        Ok(())
    }

    fn scratch(&self) -> Result<Scratch, CleanErr> {
        let storage = FjallStorage::open_temporary().map_err(GraftErr::from)?;
        RuntimeBuilder::new(self.remote.clone(), Arc::new(storage))
            .driven_handle(self.tokio.handle().clone())
            .require_signed(true)
            .build()
            .map(Scratch)
            .map_err(CleanErr::Setup)
    }

    /// The anchor in the first signed commit of the log. Anybody can have
    /// written that. It becomes trustworthy when a later commit of the log
    /// turns out to be signed with a trusted key.
    fn claimed_anchor(&self, log: &LogId) -> Checked<[u8; 32]> {
        let unverified = |reason| Kept::Unverified { reason };
        let mut lsn = LSN::FIRST;
        loop {
            let commit = self
                .wait(self.remote.get_commit(log, lsn))
                .map_err(|err| wrong_data(err, unverified))?
                .ok_or_else(|| unverified(format!("there is no commit at LSN {lsn}")))?;
            if commit.is_v2() {
                return match commit.decode_trust() {
                    Ok(DecodedPayload::Genesis { anchor, .. }) => Ok(anchor),
                    _ => Err(unverified("its first signed commit is no genesis".into()).into()),
                };
            }
            lsn = lsn.saturating_next();
        }
    }

    /// The log must have been retired, by a trusted key. Returns the successor.
    fn check_retirement(&self, scratch: &Scratch, retired: &Verified) -> Checked<Succession> {
        let unverified = |reason: &str| Kept::Unverified { reason: reason.into() };
        let commit = scratch.commit(&retired.log, retired.head)?;
        let successor = retired
            .state
            .retired
            .clone()
            .filter(|successor| retirement_of(&commit).as_ref() == Some(successor))
            .ok_or_else(|| unverified("its last commit does not retire it"))?;
        if self.config.trusted.signer_of(&commit).is_none() {
            return Err(Kept::UntrustedRetirement { signer: signer_id(&commit) }.into());
        }
        Ok(successor)
    }

    /// The key that retired the log, which [`Self::check_retirement`] has checked.
    fn retired_by(&self, scratch: &Scratch, retired: &Verified) -> Checked<KeyId> {
        let commit = scratch.commit(&retired.log, retired.head)?;
        let signer = self.config.trusted.signer_of(&commit);
        let signer = signer.ok_or(Kept::UntrustedRetirement { signer: None })?;
        Ok(signer.0)
    }

    /// The commit that retired the log must be old enough by the clock of the
    /// store. The local clock does not matter.
    fn check_grace(&self, retired: &Verified) -> Checked<()> {
        let grace = self.config.grace;
        let key = commit_key(&retired.log, retired.head);
        let times: ObjectTimes = self.wait(self.store.times(&key))?;
        match times.age() {
            Some(age) if age >= grace => Ok(()),
            age => Err(Kept::TooRecent { age, grace }.into()),
        }
    }

    /// The successor must say that it continues exactly this log, and at the
    /// commit that this log names, with the signature of a trusted key.
    fn check_succession(
        &self,
        scratch: &Scratch,
        retired: &Verified,
        successor: &Succession,
        next: &Verified,
    ) -> Checked<()> {
        let mismatch = || Kept::SuccessorMismatch { successor: next.log.clone() };
        let continued = next.state.succeeds.as_ref().ok_or_else(mismatch)?;
        let expected = Succession {
            log: retired.log.clone(),
            anchor: retired.state.anchor,
            ..successor.clone()
        };
        if continued.log != expected {
            return Err(mismatch().into());
        }
        let commit = scratch.commit(&next.log, continued.base_lsn.saturating_next())?;
        if self.config.trusted.signer_of(&commit).is_none() {
            return Err(Kept::UntrustedSuccession {
                successor: next.log.clone(),
                signer: signer_id(&commit),
            }
            .into());
        }
        Ok(())
    }

    /// The data of the successor must be there. For each of its segments there must
    /// be an object of the right size. Unless the configuration says otherwise, two
    /// states are downloaded and verified as well: where it begins, which is what the
    /// old log ends with and what is lost if the successor does not have it, and its
    /// newest one.
    fn check_data(&self, scratch: &Scratch, next: &Verified) -> Checked<()> {
        let incomplete = |reason| Kept::SuccessorData { successor: next.log.clone(), reason };
        for lsn in lsns(next.head) {
            let commit = scratch.commit(&next.log, lsn)?;
            let Some(segment) = commit.segment_idx() else {
                continue;
            };
            let frames = segment.frames.iter().map(|frame| frame.frame_size());
            let expected = frames.fold(0u64, u64::saturating_add);
            let size = self.wait(self.store.size(&segment_key(&segment.sid)))?;
            if size.is_none_or(|size| size < expected) {
                let what = size.map_or("missing".into(), |size| format!("only {size} bytes"));
                let sid = &segment.sid;
                return Err(incomplete(format!("segment {sid} is {what}")).into());
            }
        }
        if self.config.skip_data_check {
            return Ok(());
        }
        let base = next.state.succeeds.as_ref().map(|other| other.base_lsn);
        for lsn in base.into_iter().chain([next.head]) {
            scratch.audit(next, lsn).map_err(|err| match err {
                // What a client is told if a segment is not there.
                GraftErr::Logical(LogicalErr::LogRetired { .. }) => {
                    incomplete("a segment is missing".into()).into()
                }
                err => wrong_data(err, incomplete),
            })?;
        }
        Ok(())
    }

    /// Which logs name which segments, according to every commit on the remote.
    /// They are not verified: a false one can only prevent a deletion. An object
    /// that is not a commit names nothing for any client. One that cannot be read may
    /// be a commit that names any of them, so this fails then.
    fn index_segments(&self, logs: &[LogId]) -> Result<SharedIndex, CleanErr> {
        let mut index = SharedIndex::new();
        for log in logs {
            for key in self.wait(self.store.list_keys(&log_dir(log)))? {
                let Some(lsn) = parse_commit_key(log, &key) else {
                    continue;
                };
                let commit = match self.wait(self.remote.get_commit(log, lsn)) {
                    Ok(commit) => commit,
                    Err(err) if err.is_invalid_data() => None,
                    Err(source) => {
                        let (log, source) = (log.clone(), source.into());
                        return Err(CleanErr::UnreadableCommit { log, key, source });
                    }
                };
                let Some(segment) = commit.as_ref().and_then(Commit::segment_id) else {
                    continue;
                };
                let (first, second) = index
                    .entry(segment.clone())
                    .or_insert_with(|| (LogRef::new(log.clone(), lsn), None));
                if first.log != *log {
                    second.get_or_insert_with(|| LogRef::new(log.clone(), lsn));
                }
            }
        }
        Ok(index)
    }
}

impl Scratch {
    /// Fetches and verifies the whole log. Fails unless it has this anchor and
    /// every object up to its end is a valid commit.
    fn verify(&self, log: &LogId, anchor: [u8; 32]) -> Result<Verified, GraftErr> {
        self.0.pin_anchor(log, anchor)?;
        match self.0.fetch_log(log.clone(), None, None) {
            // Then all of it is there.
            Err(GraftErr::Logical(LogicalErr::LogRetired { .. })) => {}
            fetched => _ = fetched?,
        }
        let head = self.0.storage().read().latest_lsn(log)?;
        let (Some(head), Some(state)) = (head, self.0.log_trust(log)?.state) else {
            return Err(LogicalErr::AnchorPending { log: log.clone() }.into());
        };
        Ok(Verified { log: log.clone(), head, state })
    }

    fn verify_claimed(&self, cleaner: &Cleaner, log: &LogId) -> Checked<Verified> {
        let anchor = cleaner.claimed_anchor(log)?;
        self.verify(log, anchor)
            .map_err(|err| wrong_data(err, |reason| Kept::Unverified { reason }))
    }

    fn verify_successor(&self, retired: &Verified, successor: &Succession) -> Checked<Verified> {
        debug_assert_ne!(retired.log, successor.log, "refused by the trust rules");
        self.verify(&successor.log, successor.anchor)
            .map_err(|err| {
                let successor = successor.log.clone();
                wrong_data(err, |reason| Kept::SuccessorUnverified {
                    successor,
                    reason,
                })
            })
    }

    /// A commit that was verified.
    fn commit(&self, log: &LogId, lsn: LSN) -> Result<Commit, GraftErr> {
        self.0.get_commit(log, lsn)?.ok_or_else(|| {
            let expected = LogRef::new(log.clone(), lsn);
            LogicalErr::StoredCommitMismatch { commit: expected }.into()
        })
    }

    /// Every page that a commit names must have a hash. A client compares the pages
    /// that it downloads with that. So once a segment is deleted, nobody can pass off
    /// another one for it.
    ///
    /// Commits from before there were hashes have none, and neither do those that a
    /// client without the setting `require_leaf_hashes` has let pass.
    fn check_page_hashes(&self, log: &Verified) -> Checked<()> {
        for lsn in lsns(log.head) {
            let commit = self.commit(&log.log, lsn)?;
            if commit.nonempty_segment().is_some() && commit.leaf_hashes.is_empty() {
                return Err(Kept::NoPageHashes { lsn }.into());
            }
        }
        Ok(())
    }

    /// The segments that the commits of a log name, in their order.
    fn segments(&self, log: &Verified) -> Result<Vec<SegmentId>, GraftErr> {
        let mut segments = Vec::new();
        for lsn in lsns(log.head) {
            segments.extend(self.commit(&log.log, lsn)?.segment_id().cloned());
        }
        Ok(segments)
    }

    /// The successor must not need a segment that is to be deleted.
    fn check_disjoint(&self, segments: &[SegmentId], next: &Verified) -> Checked<()> {
        let deleted: HashSet<&SegmentId> = segments.iter().collect();
        for lsn in lsns(next.head) {
            let commit = self.commit(&next.log, lsn)?;
            if let Some(segment) = commit.segment_id().filter(|sid| deleted.contains(sid)) {
                return Err(shared(segment, &commit.logref()).into());
            }
        }
        Ok(())
    }

    /// Where the successor begins, it must have the content that the log had
    /// where it was continued. The hashes of the pages show that, without
    /// downloading any.
    fn check_same_content(&self, successor: &Succession, next: &Verified) -> Checked<()> {
        let differs = |reason: String| Kept::ContentDiffers { successor: next.log.clone(), reason };
        let base = next.state.succeeds.as_ref().map(|other| other.base_lsn);
        let base = base.ok_or_else(|| differs("it does not say where it begins".into()))?;
        let predecessor = &self.retired_log(next)?;
        let old = self.commit(predecessor, successor.through_lsn)?;
        let new = self.commit(&next.log, base)?;
        if old.page_count != new.page_count {
            let (old, new) = (old.page_count, new.page_count);
            return Err(differs(format!("it has {new} pages instead of {old}")).into());
        }
        let hashes = |log: &LogId, commit: &Commit| {
            self.page_hashes(&Snapshot::new(
                log.clone(),
                LSN::FIRST..=commit.lsn,
                commit.page_count,
            ))
        };
        let (old, new) = (hashes(predecessor, &old)?, hashes(&next.log, &new)?);
        for page in old.keys().chain(new.keys()) {
            // A page that no commit has is empty.
            let hash = |pages: &BTreeMap<PageIdx, Option<[u8; 32]>>| match pages.get(page) {
                Some(hash) => *hash,
                None => Some(compute_leaf_hash(*page, &Page::EMPTY)),
            };
            match (hash(&old), hash(&new)) {
                (Some(old), Some(new)) if old == new => {}
                (Some(_), Some(_)) => return Err(differs(format!("page {page}")).into()),
                _ => return Err(differs(format!("page {page} has no hash to compare")).into()),
            }
        }
        Ok(())
    }

    /// The log that `next` says it continues.
    fn retired_log(&self, next: &Verified) -> Checked<LogId> {
        let continued = next.state.succeeds.as_ref();
        let mismatch = || Kept::SuccessorMismatch { successor: next.log.clone() };
        Ok(continued.ok_or_else(mismatch)?.log.log.clone())
    }

    /// The hash of every page of the snapshot that a commit has. `None` for a
    /// page of an old commit without hashes.
    fn page_hashes(
        &self,
        snapshot: &Snapshot,
    ) -> Result<BTreeMap<PageIdx, Option<[u8; 32]>>, GraftErr> {
        let Some(last) = snapshot.page_count.last_pageidx() else {
            return Ok(BTreeMap::new());
        };
        let mut remaining = PageSet::from_range(PageIdx::FIRST..=last);
        let mut hashes = BTreeMap::new();
        for commit in self.0.storage().read().commits(snapshot) {
            let commit = commit?;
            let Some(segment) = commit.segment_idx() else {
                continue;
            };
            for page in remaining.cut(&segment.pageset).iter() {
                hashes.insert(page, commit.leaf_hashes.get(page));
            }
            if remaining.is_empty() {
                break;
            }
        }
        Ok(hashes)
    }

    /// Downloads every page that a log has at `lsn` and verifies it.
    fn audit(&self, log: &Verified, lsn: LSN) -> Result<(), GraftErr> {
        let page_count = self.commit(&log.log, lsn)?.page_count;
        let snapshot = Snapshot::new(log.log.clone(), LSN::FIRST..=lsn, page_count);
        self.0.snapshot_hydrate(snapshot.clone())?;
        self.0.verify_snapshot_trust(&snapshot)?;
        self.0.verify_snapshot_commit_hashes(&snapshot)
    }
}

fn shared(segment: &SegmentId, by: &LogRef) -> Kept {
    Kept::SharedSegment {
        segment: segment.clone(),
        log: by.log.clone(),
        key: commit_key(&by.log, by.lsn),
    }
}

fn lsns(head: LSN) -> impl Iterator<Item = LSN> {
    (1..=head.to_u64()).map(LSN::new)
}

/// The LSN of the commit with this key, which has one text form.
fn parse_commit_key(log: &LogId, key: &str) -> Option<LSN> {
    let name = key.rsplit('/').next()?;
    let lsn = LSN::try_from(!u64::from_str_radix(name, 16).ok()?).ok()?;
    (commit_key(log, lsn) == key).then_some(lsn)
}

/// The successor that a commit names, if it says that its log has ended.
/// Verifies nothing.
fn retirement_of(commit: &Commit) -> Option<Succession> {
    match commit.decode_trust() {
        Ok(DecodedPayload::Ops(ops)) => match ops.as_slice() {
            [Op::Retire(successor)] => Some(successor.clone()),
            _ => None,
        },
        _ => None,
    }
}
