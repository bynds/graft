//! What must hold before the segments of a log are deleted.
//!
//! Everything that is read here comes from a remote that others write to. The
//! commits are fetched and verified by a [`Runtime`] with an empty store, set to
//! use signed logs only, as any client would. What it has verified is what
//! counts. Listings only ever speak against a deletion.

use std::{
    collections::{BTreeMap, HashSet},
    pin::pin,
    sync::Arc,
    time::Duration,
};

use futures::{StreamExt, TryStreamExt, future, stream};

use super::{CleanErr, Cleaner, Deletion, READ_CONCURRENCY, Run, SharedIndex, keys::signer_id};
use crate::{
    GraftErr, LogicalErr,
    core::{
        LogId, PageIdx, SegmentId,
        commit::Commit,
        compute_leaf_hash,
        logref::LogRef,
        lsn::{LSN, LSNRangeExt},
        page::Page,
        pageset::PageSet,
    },
    local::fjall_storage::FjallStorage,
    remote::{
        ObjectErrorKind, RemoteErr,
        cleaner_store::{
            ObjectTimes, commit_key, commits_dir, log_dir, parse_segment_key, segment_key,
            segments_dir,
        },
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

    #[error(
        "there is not enough space for temporary files to check it: {reason}. Make some, or set \
         TMPDIR to another directory"
    )]
    NoSpace { reason: String },

    #[error("the limit for this run is reached; a later run will look at it")]
    Limit,
}

impl Kept {
    /// A name of the reason that does not change, for programs.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotALog => "not_a_log",
            Self::NotRetired => "in_use",
            Self::OldVersion => "old_version",
            Self::NoPageHashes { .. } => "no_page_hashes",
            Self::UnexpectedObject { .. } => "unexpected_object",
            Self::UnreadableHead { .. } => "unreadable_head",
            Self::Unverified { .. } => "unverified",
            Self::UntrustedRetirement { .. } => "untrusted_retirement",
            Self::PredecessorExists { .. } => "predecessor_first",
            Self::TooRecent { .. } => "too_recent",
            Self::SuccessorUnverified { .. } => "successor_unverified",
            Self::SuccessorMismatch { .. } => "successor_mismatch",
            Self::UntrustedSuccession { .. } => "untrusted_succession",
            Self::ContentDiffers { .. } => "content_differs",
            Self::SuccessorData { .. } => "successor_data",
            Self::SharedSegment { .. } => "shared_segment",
            Self::ListingIncomplete { .. } => "listing_incomplete",
            Self::NoSpace { .. } => "no_space",
            Self::Limit => "limit",
        }
    }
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
pub(super) enum Stop {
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

pub(super) type Checked<T> = Result<T, Stop>;

/// How many logs are listed at a time to find out who uses a segment. The names of their
/// objects are held in memory.
const LISTED_LOGS: usize = 8;

/// Whether there is a log that claims to be retired. `None` if it has no objects.
pub(super) type Survey = Checked<Option<()>>;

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
pub(super) struct Scratch(Runtime);

impl Run<'_> {
    /// Decides whether `log` may be deleted. `None` if there is nothing of it.
    pub(super) fn examine(
        &mut self,
        log: &LogId,
        survey: Survey,
        logs: &[LogId],
    ) -> Result<Option<Result<Allowed, Kept>>, CleanErr> {
        match self.check(log, survey, logs) {
            Ok(allowed) => Ok(allowed.map(Ok)),
            Err(Stop::Kept(kept)) => Ok(Some(Err(kept))),
            Err(Stop::Failed(err)) => Err(err),
        }
    }

    fn check(&mut self, log: &LogId, survey: Survey, logs: &[LogId]) -> Checked<Option<Allowed>> {
        let cleaner = self.cleaner;
        let Some(()) = survey? else {
            return Ok(None);
        };
        if self.limit_reached() {
            return Err(Kept::Limit.into());
        }

        let scratch = cleaner.scratch()?;
        let retired = scratch.verify_claimed(cleaner, log)?;
        let successor = cleaner.check_retirement(&scratch, &retired)?;
        self.check_predecessor(&retired)?;
        cleaner.check_grace(&retired)?;

        // The same listing as the one that finds the segments of other logs.
        let keys = cleaner.wait(cleaner.store.list_keys(&commits_dir(log)))?;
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
    /// between logs.
    ///
    /// Segments are stored below the log whose commit names them, so deleting
    /// those of one log cannot take an object from another, whatever a commit
    /// names. This check does not have to be relied on for that any more.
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
    pub(super) async fn survey(&self, log: &LogId) -> Survey {
        let keys = self.store.list_keys(&log_dir(log)).await?;
        if keys.is_empty() {
            return Ok(None);
        }
        let mut head = None;
        let segments = segments_dir(log);
        for key in &keys {
            // Segments say nothing about whether the log has ended.
            if key.starts_with(&segments) && parse_segment_key(key).is_some() {
                continue;
            }
            let lsn =
                parse_commit_key(log, key).ok_or(Kept::UnexpectedObject { key: key.clone() })?;
            head = head.max(Some(lsn));
        }
        let unreadable = |reason| Kept::UnreadableHead { reason };
        let Some(head) = head else {
            return Err(Kept::NotRetired.into());
        };
        let commit = self.remote.get_commit(log, head).await;
        let commit = commit
            .map_err(|err| wrong_data(err, unreadable))?
            .ok_or_else(|| unreadable("it is gone".into()))?;
        if retirement_of(&commit).is_none() {
            return Err(Kept::NotRetired.into());
        }
        Ok(Some(()))
    }

    pub(super) fn scratch(&self) -> Result<Scratch, CleanErr> {
        let storage = FjallStorage::open_temporary().map_err(GraftErr::from)?;
        #[cfg(test)]
        let builder = RuntimeBuilder::legacy_fixture(self.remote.clone(), Arc::new(storage));
        #[cfg(not(test))]
        let builder = RuntimeBuilder::new(self.remote.clone(), Arc::new(storage));
        builder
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
        let commits = (LSN::FIRST..=LSN::LAST).iter();
        let commits = self.remote.stream_commits_ordered(log, commits);
        let first = commits.try_skip_while(|commit| future::ready(Ok(!commit.is_v2())));
        let first = self
            .wait(pin!(first).try_next())
            .map_err(|err| wrong_data(err, unverified))?
            .ok_or_else(|| unverified("it has no genesis".into()))?;
        match first.decode_trust() {
            Ok(DecodedPayload::Genesis { anchor, .. }) => Ok(anchor),
            _ => Err(unverified("its first signed commit is no genesis".into()).into()),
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
        let mut expected = Vec::new();
        for lsn in lsns(next.head) {
            let commit = scratch.commit(&next.log, lsn)?;
            if let Some(segment) = commit.segment_idx() {
                let frames = segment.frames.iter().map(|frame| frame.frame_size());
                let size = frames.fold(0u64, u64::saturating_add);
                expected.push((segment.sid.clone(), size));
            }
        }
        let sizes = stream::iter(expected).map(|(sid, expected)| async move {
            let size = self.store.size(&segment_key(&next.log, &sid)).await?;
            Ok::<_, Stop>((sid, expected, size))
        });
        let wrong = sizes
            .buffered(READ_CONCURRENCY)
            .try_skip_while(|(_, expected, size)| {
                future::ready(Ok(size.is_some_and(|size| size >= *expected)))
            });
        if let Some((sid, _, size)) = self.wait(pin!(wrong).try_next())? {
            let what = size.map_or("missing".into(), |size| format!("only {size} bytes"));
            return Err(incomplete(format!("segment {sid} is {what}")).into());
        }
        if self.config.skip_data_check {
            return Ok(());
        }
        let base = next.state.succeeds.as_ref().map(|other| other.base_lsn);
        scratch
            .audit(next, base.into_iter().chain([next.head]))
            .map_err(|err| wrong_data(err, incomplete))
    }

    /// Which logs name which segments, according to every commit on the remote.
    /// They are not verified: a false one can only prevent a deletion. An object
    /// that is not a commit names nothing for any client. One that cannot be read may
    /// be a commit that names any of them, so this fails then.
    fn index_segments(&self, logs: &[LogId]) -> Result<SharedIndex, CleanErr> {
        let keys = stream::iter(logs)
            .map(|log| async move {
                let keys = self.store.list_keys(&commits_dir(log)).await?;
                let commits = keys.into_iter().filter_map(|key| {
                    Some((LogRef::new(log.clone(), parse_commit_key(log, &key)?), key))
                });
                Ok::<_, CleanErr>(stream::iter(commits.collect::<Vec<_>>()).map(Ok))
            })
            .buffer_unordered(LISTED_LOGS)
            .try_flatten();
        let commits = keys.map_ok(|(at, key)| async move {
            match self.remote.get_commit(&at.log, at.lsn).await {
                Ok(commit) => Ok((at, commit.and_then(|commit| commit.segment_id().cloned()))),
                Err(err) if err.is_invalid_data() => Ok((at, None)),
                Err(source) => {
                    Err(CleanErr::UnreadableCommit { log: at.log, key, source: source.into() })
                }
            }
        });
        let index = commits.try_buffer_unordered(READ_CONCURRENCY).try_fold(
            SharedIndex::new(),
            |mut index, (at, segment)| {
                if let Some(segment) = segment {
                    let (first, second) =
                        index.entry(segment).or_insert_with(|| (at.clone(), None));
                    if first.log != at.log {
                        second.get_or_insert(at);
                    }
                }
                future::ready(Ok(index))
            },
        );
        self.wait(index)
    }
}

impl Scratch {
    /// Test-only: the data check for a successor. Returns how many pages are stored then.
    #[cfg(all(test, feature = "signer-software", feature = "testutil"))]
    pub(super) fn check_data_for_test(
        &self,
        cleaner: &Cleaner,
        log: &LogId,
        anchor: [u8; 32],
    ) -> usize {
        let next = self.verify(log, anchor).unwrap();
        assert!(cleaner.check_data(self, &next).is_ok());
        self.0.storage().cached_pages_for_test()
    }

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

    /// Downloads every page that a log has at any of these commits and compares it with
    /// its hash. Keeps none of them.
    fn audit(&self, log: &Verified, lsns: impl Iterator<Item = LSN>) -> Result<(), GraftErr> {
        let mut snapshots = Vec::new();
        for lsn in lsns {
            let page_count = self.commit(&log.log, lsn)?.page_count;
            let snapshot = Snapshot::new(log.log.clone(), LSN::FIRST..=lsn, page_count);
            self.0.verify_snapshot_trust(&snapshot)?;
            snapshots.push(snapshot);
        }
        self.0.check_remote_pages(snapshots)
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
