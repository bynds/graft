//! Verifies fetched commits and stores them.
//!
//! Verification reads the log as it is stored but does not lock the store,
//! because it can take long. Before the commits are written, the lock is taken
//! and everything the verification depended on is compared. If any of it
//! changed, the commits are verified again.
//!
//! In a signed log each commit is verified with what is before it only. So if
//! one is rejected, those before it are stored all the same.

use std::{borrow::Cow, collections::BTreeSet, sync::atomic::Ordering};

use super::{
    FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard, StoredCommit,
    fjall_typed::ReadableExt, log_trust::LogIntegrity, pending_push::LandedPush,
};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, commit::Commit, commit_hash::CommitHash, logref::LogRef, lsn::LSN},
    trust::{
        genesis::verify_genesis,
        mode::{AnchorSource, LogMode, TrustAudit},
        verify::TrustHead,
    },
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// How often a call verifies again because the log changed meanwhile. Each
/// time, someone else made progress on it.
const MAX_REPEATS: usize = 8;

/// One step of a fetch.
#[derive(Debug, Default)]
pub(crate) struct FetchedCommits {
    /// What [`StoreOutcome::held`] was after the step before.
    pub held: Vec<Commit>,
    /// The commits that come next in the log.
    pub commits: Vec<Commit>,
    /// Older checkpoints that `commits` refer to.
    pub refetched: Vec<Commit>,
}

#[derive(Debug)]
pub(crate) struct StoreOutcome {
    /// How many commits were not stored before.
    pub stored: usize,
    /// The newest commit that is stored now.
    pub head: Option<LSN>,
    /// Unsigned commits of a log whose anchor is pinned. They are not stored
    /// until a genesis that attests them has been verified with them.
    pub held: Vec<Commit>,
    /// Why the step was not stored completely, if it was not.
    pub rejected: Option<Rejection>,
}

/// What the remote has at `lsn` is not to be stored, and so nothing after it.
#[derive(Debug)]
pub(crate) struct Rejection {
    pub lsn: LSN,
    pub err: GraftErr,
}

/// Where a verification stopped.
#[derive(Debug)]
enum Stop {
    /// This commit failed a check.
    Refused(LSN, LogicalErr),
    /// At the LSN that the caller rejects.
    AsTold,
}

/// One step of a fetch, as it is verified.
#[derive(Clone, Copy)]
struct Step<'a> {
    run: &'a [Commit],
    /// How many commits at the start of `run` were verified on their own by an
    /// earlier step.
    checked: usize,
    refetched: &'a [Commit],
    /// See [`FjallStorage::store_valid_prefix`].
    required_from: Option<LSN>,
    /// The LSN that the caller rejects.
    stop_at: Option<LSN>,
}

/// What a verification depended on besides the commits it was given.
#[derive(Debug, PartialEq, Eq)]
struct Basis {
    head: Option<(LSN, Option<CommitHash>)>,
    generation: u64,
    forgotten: u64,
}

/// Commits that may be stored as long as the basis is the same.
#[derive(Debug)]
struct Verified {
    basis: Basis,
    /// How many commits of the run were verified. The others are left out.
    end: usize,
    stop: Option<Stop>,
    /// How many commits at the start of the run are stored already.
    known: usize,
    /// The lowest LSN that is seen to have leaf hashes.
    observed: Option<LSN>,
    /// From where on leaf hashes are required, `observed` included.
    required_from: Option<LSN>,
    /// The mode of the log after the run.
    mode: LogMode,
    /// The trust head after the run, if the run changes it.
    trust: Option<TrustHead>,
}

enum FailedWith {
    Err(FjallStorageErr),
    /// See [`Stop::AsTold`].
    AsTold,
}

impl<E: Into<FjallStorageErr>> From<E> for FailedWith {
    fn from(err: E) -> Self {
        Self::Err(err.into())
    }
}

/// Nothing of the run may be stored.
struct Failed {
    err: FailedWith,
    /// The lowest LSN in the run with verified leaf hashes, if that is to be
    /// remembered although nothing is stored.
    verified_from: Option<LSN>,
}

impl FjallStorage {
    /// Verifies one step of a fetch and stores it. `required_from` can demand
    /// leaf hashes earlier than the log does.
    ///
    /// The caller can reject the commit at an LSN for a reason of its own, be
    /// it valid or not, or not a commit at all, in which case the step ends
    /// before it. If the step has a commit there, it is verified, and an error
    /// it has itself takes precedence. Nothing at or after that LSN is stored.
    ///
    /// What becomes of the commits before one that is rejected, by the caller
    /// or because it fails a check, depends on the log as it was before:
    ///
    /// - If it was signed, they are stored, and the outcome names the
    ///   rejection. The head is then the commit before the rejected one.
    /// - Otherwise nothing is stored, not even if the step has a valid genesis.
    ///   A commit that fails a check is an error, and a rejection by the caller
    ///   is in the outcome. If the log is not known to be signed, the boundary
    ///   of the leaf hashes that did verify is kept, so that a later fetch
    ///   cannot accept a commit without them there.
    ///
    /// It is always an error, and nothing is stored, if a commit contradicts
    /// what is stored already.
    pub(crate) fn store_valid_prefix(
        &self,
        log: &LogId,
        fetched: FetchedCommits,
        mut rejection: Option<Rejection>,
        required_from: Option<LSN>,
    ) -> Result<StoreOutcome> {
        let stop_at = rejection.as_ref().map(|rejection| rejection.lsn);
        let (mut outcome, stop) = self.store_step(log, fetched, stop_at, required_from, None)?;
        outcome.rejected = match stop {
            None => None,
            Some(Stop::Refused(lsn, err)) => Some(Rejection { lsn, err: err.into() }),
            Some(Stop::AsTold) => rejection.take(),
        };
        Ok(outcome)
    }

    /// [`Self::store_valid_prefix`], for a caller that expects every commit to
    /// be valid. If one is not, that is the error, also if commits before it
    /// were stored.
    #[cfg(any(test, feature = "trust-changes"))]
    pub(crate) fn store_fetched_commits(
        &self,
        log: &LogId,
        fetched: FetchedCommits,
        required_from: Option<LSN>,
    ) -> Result<StoreOutcome> {
        match self.store_step(log, fetched, None, required_from, None)? {
            (_, Some(Stop::Refused(_, err))) => Err(err.into()),
            (outcome, _) => Ok(outcome),
        }
    }

    /// Stores the signed commit of a push that the remote has, unless a fetch
    /// has done so, and completes the push in the same batch.
    pub(super) fn store_landed_push(&self, landed: LandedPush<'_>, commit: Commit) -> Result<()> {
        let log = commit.log.clone();
        let fetched = FetchedCommits {
            commits: vec![commit],
            ..FetchedCommits::default()
        };
        match self.store_step(&log, fetched, None, None, Some(landed))? {
            (_, Some(Stop::Refused(_, err))) => Err(err.into()),
            _ => Ok(()),
        }
    }

    fn store_step(
        &self,
        log: &LogId,
        fetched: FetchedCommits,
        stop_at: Option<LSN>,
        required_from: Option<LSN>,
        landed: Option<LandedPush<'_>>,
    ) -> Result<(StoreOutcome, Option<Stop>)> {
        let FetchedCommits { held, commits, refetched } = fetched;
        #[cfg(feature = "testutil")]
        self.fetch_test_hooks
            .largest_store
            .fetch_max(commits.len() + refetched.len(), Ordering::Relaxed);
        let checked = held.len();
        let mut run = held;
        run.extend(commits);
        for _ in 0..=MAX_REPEATS {
            // Read before the snapshot is taken: see `log_forget`.
            let forgotten = self.forgotten.load(Ordering::SeqCst);
            let step = Step {
                run: &run,
                checked,
                refetched: &refetched,
                required_from,
                stop_at,
            };
            let mut verified = match self.read().verify_fetched(log, step, forgotten) {
                Ok(verified) => verified,
                Err(Failed { err, verified_from }) => {
                    if verified_from.is_some() {
                        self.read_write().keep_boundary(log, verified_from)?;
                    }
                    return match err {
                        FailedWith::Err(err) => Err(err),
                        FailedWith::AsTold => {
                            let outcome = StoreOutcome {
                                stored: 0,
                                head: self.read().latest_lsn(log)?,
                                held: Vec::new(),
                                rejected: None,
                            };
                            Ok((outcome, Some(Stop::AsTold)))
                        }
                    };
                }
            };
            #[cfg(test)]
            self.run_before_store_hook();
            let writer = self.read_write();
            let forgotten = self.forgotten.load(Ordering::SeqCst);
            if writer.read.basis(log, forgotten)? == verified.basis {
                let stop = verified.stop.take();
                return Ok((writer.store_verified(log, run, verified, landed)?, stop));
            }
        }
        Err(LogicalErr::StoreContention { log: log.clone() }.into())
    }

    /// Keeps the boundary shown by the leading commits of a step that could not
    /// be fetched completely. Stops at the first commit that does not check
    /// out. Stores no commits.
    pub(crate) fn record_verified_boundary(
        &self,
        log: &LogId,
        commits: &[Commit],
        required_from: Option<LSN>,
    ) -> Result<()> {
        let mut verified_from: Option<LSN> = None;
        {
            let reader = self.read();
            let boundary = reader.integrity_or_legacy(log)?.leaf_hash_min_lsn;
            let required_from = boundary.into_iter().chain(required_from).min();
            for commit in commits {
                let stored = reader.get_commit(log, commit.lsn)?;
                if commit.is_v2()
                    || stored.is_some_and(|stored| stored != *commit)
                    || commit.verify_leaf_index(required_from).is_err()
                {
                    break;
                }
                if commit.establishes_leaf_hash_boundary() {
                    verified_from = verified_from.into_iter().chain([commit.lsn]).min();
                }
            }
        }
        if verified_from.is_some() {
            self.read_write().keep_boundary(log, verified_from)?;
        }
        Ok(())
    }
}

impl ReadGuard<'_> {
    fn basis(&self, log: &LogId, forgotten: u64) -> Result<Basis> {
        Ok(Basis {
            head: self
                .latest_header(log)?
                .map(|stored| (stored.header.lsn, stored.header.commit_hash)),
            generation: self
                .stored_integrity(log)?
                .map_or(0, |record| record.generation),
            forgotten,
        })
    }

    /// The record of the log, or what it will be once it is written.
    pub(super) fn integrity_or_legacy(&self, log: &LogId) -> Result<LogIntegrity> {
        match self.stored_integrity(log)? {
            Some(record) => Ok(record),
            None => Ok(LogIntegrity {
                leaf_hash_min_lsn: self.legacy_log_boundary(log)?,
                ..LogIntegrity::default()
            }),
        }
    }

    /// The stored commits up to `last`, oldest first. The content of each is
    /// checked against its hash: a row of an older version may never have been.
    pub(super) fn checked_history(
        &self,
        log: &LogId,
        last: Option<LSN>,
        required_from: Option<LSN>,
    ) -> impl Iterator<Item = Result<Commit>> {
        last.into_iter()
            .flat_map(move |last| {
                let range = LogRef::new(log.clone(), last)..=LogRef::new(log.clone(), LSN::FIRST);
                self.snapshot.range(&self.ks().log, range).values().rev()
            })
            .map(move |stored: Result<StoredCommit>| {
                let commit = self.full_commit(stored?)?;
                commit.verify_binding(required_from)?;
                Ok(commit)
            })
    }

    /// The trust head of a signed log, which must belong to its newest commit.
    pub(super) fn trust_head_at(&self, log: &LogId, head: Option<&Commit>) -> Result<TrustHead> {
        let trust = self.trust_head(log)?;
        trust
            .filter(|trust| {
                head.is_some_and(|head| {
                    head.lsn == trust.lsn && head.commit_hash.as_ref() == Some(&trust.hash)
                })
            })
            .ok_or_else(|| {
                let lsn = head.map_or(LSN::FIRST, |head| head.lsn);
                LogicalErr::TrustStateMismatch { commit: LogRef::new(log.clone(), lsn) }.into()
            })
    }

    /// Verifies the commits of a step.
    fn verify_fetched(
        &self,
        log: &LogId,
        step: Step<'_>,
        forgotten: u64,
    ) -> std::result::Result<Verified, Failed> {
        let mut verified_from = None;
        self.verify_fetched_inner(log, step, forgotten, &mut verified_from)
            .map_err(|err| Failed { err, verified_from })
    }

    fn verify_fetched_inner(
        &self,
        log: &LogId,
        step: Step<'_>,
        forgotten: u64,
        verified_from: &mut Option<LSN>,
    ) -> std::result::Result<Verified, FailedWith> {
        let Step { run, checked, refetched, .. } = step;
        // The commit that this client wrote was allowed when it was recorded. It
        // may be the one that makes the log a signed one.
        if !self.is_own_trust_commit(log, run)? {
            self.check_fetch(log)?;
        }
        let basis = self.basis(log, forgotten)?;
        let integrity = self.integrity_or_legacy(log)?;
        let is_signed = integrity.mode.is_signed();
        let head = self
            .latest_header(log)?
            .map(|stored| stored.header.as_predecessor());
        let head_lsn = head.as_ref().map(|head| head.lsn);
        let observe = |run: &[Commit]| {
            run.iter()
                .chain(refetched)
                .filter(|commit| commit.establishes_leaf_hash_boundary())
                .map(|commit| commit.lsn)
                .min()
        };
        let required_from = [
            integrity.leaf_hash_min_lsn,
            observe(run),
            step.required_from,
        ]
        .into_iter()
        .flatten()
        .min();
        // Every LSN that a checkpoint list in this step names. The fetch hands
        // over each of these commits as well. A commit after the genesis can
        // only name itself. If a new one names another, that is its own fault
        // and not one of the commit it names.
        let referenced: BTreeSet<LSN> = run
            .iter()
            .filter(|commit| !is_signed || Some(commit.lsn) <= head_lsn)
            .chain(refetched)
            .flat_map(|commit| commit.checkpoints().iter().copied())
            .collect();
        // Leaf hashes of a log whose anchor is pinned mean nothing before the
        // genesis is verified, and those of a signed log are always there.
        let keep_boundary = integrity.mode == LogMode::Unpinned;
        let check_known = |commit: &Commit, known: &Commit| -> Result<()> {
            if known != commit {
                return Err(LogicalErr::StoredCommitMismatch { commit: commit.logref() }.into());
            }
            Ok(())
        };
        let check_checkpoint = |commit: &Commit| -> Result<()> {
            // A commit named as a checkpoint must say so itself.
            if referenced.contains(&commit.lsn) && !commit.is_checkpoint() {
                return Err(LogicalErr::InvalidCheckpoint { checkpoint: commit.logref() }.into());
            }
            Ok(())
        };
        let mut note_verified = |commit: &Commit| {
            if keep_boundary && !commit.is_v2() && commit.establishes_leaf_hash_boundary() {
                *verified_from = verified_from.iter().copied().chain([commit.lsn]).min();
            }
        };

        let mut verifier = RunVerifier {
            reader: self,
            log,
            run,
            known: 0,
            head_lsn,
            required_from,
            mode: integrity.mode,
            previous: head,
            trust: None,
        };
        let pin = integrity.pin.as_ref();
        let mut end = run.len();
        let mut stop = step.stop_at.map(|_| Stop::AsTold);
        for (index, commit) in run.iter().enumerate() {
            if step.stop_at.is_some_and(|lsn| commit.lsn > lsn) {
                end = index;
                break;
            }
            // This commit is not part of what is stored if the caller rejects
            // it, or if another one is pinned.
            let pinned = pin.filter(|pin| pin.lsn == commit.lsn);
            let is_told = step.stop_at == Some(commit.lsn);
            let trust_before = (is_told || pinned.is_some()).then(|| verifier.trust.clone());
            if Some(commit.lsn) <= head_lsn {
                let stored = self
                    .get_commit(log, commit.lsn)?
                    .ok_or_else(|| non_contiguous(log, head_lsn, commit.lsn))?;
                check_known(commit, &stored)?;
                check_checkpoint(commit)?;
                commit.verify_binding(required_from)?;
                verifier.known = index + 1;
            } else {
                let previous = verifier.previous.as_ref().map(|commit| commit.lsn);
                if previous.map_or(Some(LSN::FIRST), |lsn| lsn.checked_next()) != Some(commit.lsn) {
                    return Err(non_contiguous(log, previous, commit.lsn).into());
                }
                check_checkpoint(commit)?;
                if let Some(err) = verifier.accept(index, commit, index < checked)? {
                    if !is_signed {
                        return Err(err.into());
                    }
                    end = index;
                    stop = Some(Stop::Refused(commit.lsn, err));
                    break;
                }
            }
            // It is valid, but whoever pinned a head has seen another one.
            if let Some(pin) = pinned.filter(|pin| commit.commit_hash() != Some(&pin.hash)) {
                let err = LogicalErr::HeadConflict {
                    log: log.clone(),
                    lsn: commit.lsn,
                    stored: commit.commit_hash.clone(),
                    claimed: pin.hash.clone(),
                };
                if !is_signed {
                    return Err(err.into());
                }
                verifier.trust = trust_before.flatten();
                end = index;
                stop = Some(Stop::Refused(commit.lsn, err));
                break;
            }
            if let Some(trust) = trust_before.filter(|_| is_told) {
                verifier.trust = trust;
                end = index;
                break;
            }
            note_verified(commit);
        }
        if !is_signed && stop.is_some() {
            return Err(FailedWith::AsTold);
        }
        let run = run.get(..end).unwrap_or(run);
        for commit in refetched {
            let known = match find(run, commit.lsn) {
                Some(known) => Cow::Borrowed(known),
                None => Cow::Owned(
                    self.get_commit(log, commit.lsn)?
                        .ok_or_else(|| non_contiguous(log, head_lsn, commit.lsn))?,
                ),
            };
            check_known(commit, &known)?;
            check_checkpoint(commit)?;
            commit.verify_binding(required_from)?;
            note_verified(commit);
        }
        Ok(Verified {
            basis,
            end,
            stop,
            known: verifier.known,
            observed: observe(run),
            required_from,
            mode: verifier.mode,
            trust: verifier.trust,
        })
    }

    /// Verifies the signed commits of a log again, up to `through`, and what is
    /// stored about its keys.
    pub(crate) fn audit_log_trust(
        &self,
        log: &LogId,
        through: LSN,
        required_from: Option<LSN>,
    ) -> Result<TrustAudit> {
        let mode = self.log_mode(log)?;
        let LogMode::Signed { anchor, genesis_lsn, .. } = mode else {
            return Ok(TrustAudit {
                mode,
                signed_commits: 0,
                keys_usable: 0,
                keys_revoked: 0,
            });
        };
        let head = self
            .latest_header(log)?
            .map(|stored| stored.header.as_predecessor());
        let stored = self.trust_head_at(log, head.as_ref())?;
        let mismatch = || {
            FjallStorageErr::from(LogicalErr::TrustStateMismatch {
                commit: LogRef::new(log.clone(), stored.lsn),
            })
        };
        // These need nothing but the newest commit.
        let head_digest = self
            .commit_header(&LogRef::new(log.clone(), stored.lsn))?
            .header
            .trust_state;
        if stored.state.digest() != stored.digest
            || head_digest != stored.digest.as_slice()
            || stored.state.anchor != anchor
            || stored.state.genesis_lsn != genesis_lsn
        {
            return Err(mismatch());
        }

        let mut signed_commits = 0;
        if through >= genesis_lsn {
            let missing = |lsn| {
                FjallStorageErr::from(LogicalErr::NonContiguousFetch {
                    log: log.clone(),
                    expected: lsn,
                    got: stored.lsn,
                })
            };
            let genesis = self
                .get_commit(log, genesis_lsn)?
                .ok_or_else(|| missing(genesis_lsn))?;
            let before = genesis_lsn.checked_prev();
            let previous = match before {
                Some(lsn) => Some(self.commit_header(&LogRef::new(log.clone(), lsn))?.header),
                None => None,
            };
            let history = self.checked_history(log, before, required_from);
            let (_, state) = verify_genesis(&genesis, previous.as_ref(), history, Some(anchor))?;
            let mut replayed = TrustHead::new(&genesis, state).ok_or_else(mismatch)?;
            let mut previous = genesis.as_predecessor();
            signed_commits = 1;
            while replayed.lsn < through {
                let lsn = replayed.lsn.saturating_next();
                let commit = self.get_commit(log, lsn)?.ok_or_else(|| missing(lsn))?;
                replayed.advance(&commit, &previous, |lsn| self.commit_hash_at(log, lsn))?;
                previous = commit.as_predecessor();
                signed_commits += 1;
            }
            // Compares every field: the digest leaves some out.
            if replayed.lsn == stored.lsn && replayed != stored {
                return Err(mismatch());
            }
        }
        let keys = stored.state.keys.values();
        let keys_revoked = keys.filter(|key| key.revoked_lsn.is_some()).count();
        Ok(TrustAudit {
            mode,
            signed_commits,
            keys_usable: stored.state.keys.len() - keys_revoked,
            keys_revoked,
        })
    }

    pub(super) fn commit_hash_at(&self, log: &LogId, lsn: LSN) -> Result<Option<CommitHash>> {
        Ok(self
            .snapshot
            .get(&self.ks().log, &LogRef::new(log.clone(), lsn))?
            .and_then(|stored| stored.header.commit_hash))
    }
}

/// Walks over the commits of a run that are not stored yet.
struct RunVerifier<'a, 'b> {
    reader: &'a ReadGuard<'b>,
    log: &'a LogId,
    run: &'a [Commit],
    known: usize,
    head_lsn: Option<LSN>,
    required_from: Option<LSN>,
    mode: LogMode,
    /// The commit before the next one.
    previous: Option<Commit>,
    /// The trust head after `previous`, once a signed commit was accepted.
    trust: Option<TrustHead>,
}

impl RunVerifier<'_, '_> {
    /// Verifies the commit at `index`. `checked` says that its leaf index is
    /// known to match its hash.
    ///
    /// Returns what is wrong with a commit of a signed log. Then nothing has
    /// changed. Any other error may have to do with more than this commit.
    fn accept(
        &mut self,
        index: usize,
        commit: &Commit,
        checked: bool,
    ) -> Result<Option<LogicalErr>> {
        match self.mode {
            LogMode::Signed { .. } => {
                if let Some(err) = self.accept_signed(commit)? {
                    return Ok(Some(err));
                }
            }
            _ if commit.is_v2() => self.accept_genesis(index, commit)?,
            // Without leaf hashes it depends on `required_from` whether the
            // commit is acceptable, and that may be lower now.
            _ if checked && !commit.leaf_hashes.is_empty() => {}
            _ => commit.verify_leaf_index(self.required_from)?,
        }
        self.previous = Some(commit.as_predecessor());
        Ok(None)
    }

    fn accept_genesis(&mut self, index: usize, commit: &Commit) -> Result<()> {
        let (expected, source) = match self.mode {
            LogMode::Expecting { anchor } => (Some(anchor), AnchorSource::Configured),
            _ => (None, AnchorSource::FirstUse),
        };
        let earlier = self.run.get(self.known..index).unwrap_or_default();
        let history = self
            .reader
            .checked_history(self.log, self.head_lsn, self.required_from)
            .map(|commit| commit.map(Cow::Owned))
            .chain(earlier.iter().map(|commit| Ok(Cow::Borrowed(commit))));
        let (anchor, state) = verify_genesis::<Cow<'_, Commit>, FjallStorageErr>(
            commit,
            self.previous.as_ref(),
            history,
            expected,
        )?;
        self.mode = LogMode::Signed { anchor, source, genesis_lsn: commit.lsn };
        self.trust = TrustHead::new(commit, state);
        Ok(())
    }

    fn accept_signed(&mut self, commit: &Commit) -> Result<Option<LogicalErr>> {
        let mut trust = match self.trust.take() {
            Some(trust) => trust,
            None => self
                .reader
                .trust_head_at(self.log, self.previous.as_ref())?,
        };
        let previous = self
            .previous
            .as_ref()
            .ok_or_else(|| non_contiguous(self.log, None, commit.lsn))?;
        let (reader, log, run) = (self.reader, self.log, self.run);
        let result = trust.advance(commit, previous, |lsn| match find(run, lsn) {
            Some(other) => Ok(other.commit_hash.clone()),
            None => reader.commit_hash_at(log, lsn),
        });
        self.trust = Some(trust);
        match result {
            Ok(()) => Ok(None),
            Err(FjallStorageErr::LogicalErr(err)) => Ok(Some(err)),
            Err(err) => Err(err),
        }
    }
}

/// Finds the commit at `lsn` in a run, which is in the order of the log.
fn find(run: &[Commit], lsn: LSN) -> Option<&Commit> {
    let index = run.binary_search_by_key(&lsn, |commit| commit.lsn).ok()?;
    run.get(index)
}

fn non_contiguous(log: &LogId, previous: Option<LSN>, got: LSN) -> FjallStorageErr {
    LogicalErr::NonContiguousFetch {
        log: log.clone(),
        expected: previous.map_or(LSN::FIRST, |lsn| lsn.saturating_next()),
        got,
    }
    .into()
}

impl ReadWriteGuard<'_> {
    /// Lowers the boundary of a log that is not known to be signed.
    fn keep_boundary(&self, log: &LogId, verified_from: Option<LSN>) -> Result<()> {
        if self.read.log_mode(log)? != LogMode::Unpinned {
            return Ok(());
        }
        let mut batch = self.read.storage.batch();
        self.stage_log_boundary(&mut batch, log, verified_from)?;
        // This comes before the error that the caller has, which must not be hidden by one
        // of a store that takes no writes, if there is nothing to write.
        if batch.is_empty() {
            return Ok(());
        }
        batch.commit()
    }

    fn store_verified(
        &self,
        log: &LogId,
        mut run: Vec<Commit>,
        verified: Verified,
        landed: Option<LandedPush<'_>>,
    ) -> Result<StoreOutcome> {
        let Verified {
            basis,
            end,
            stop: _,
            known,
            observed,
            required_from,
            mut mode,
            trust,
        } = verified;
        run.truncate(end);
        self.read.check_not_local(log)?;
        let mut batch = self.read.storage.batch();
        // After the rejected commits are gone: none of those has landed.
        let trust_landed = self.stage_landed_trust(&mut batch, log, &run, &mut mode)?;
        if let (Some(landed), Some(commit)) = (&landed, run.last()) {
            self.stage_signed_push(&mut batch, landed, commit)?;
        }
        let new = run.split_off(known.min(run.len()));
        let head = basis.head.map(|(lsn, _)| lsn);
        if matches!(mode, LogMode::Expecting { .. }) {
            return Ok(StoreOutcome {
                stored: 0,
                head,
                held: new,
                rejected: None,
            });
        }
        let stored = new.len();
        let head = new.last().map(|commit| commit.lsn).or(head);
        self.update_log_integrity(&mut batch, log, |record| {
            record.observe_boundary(observed);
            record.mode = mode;
            if let Some(head) = head {
                record.stored_through(head);
            }
        })?;
        for commit in new {
            let has_binding = commit.establishes_leaf_hash_boundary()
                || required_from.is_some_and(|min| commit.lsn >= min);
            batch.store_commit(commit, has_binding);
        }
        if let Some(trust) = trust {
            batch.write_trust_head(log, trust);
        }
        if trust_landed || landed.is_some() {
            batch.commit_synced()?;
        } else {
            batch.commit()?;
        }
        Ok(StoreOutcome {
            stored,
            head,
            held: Vec::new(),
            rejected: None,
        })
    }

    /// Stores commits as a fetch does, for tests that hold no lock.
    #[cfg(test)]
    pub(crate) fn store_fetched_commits(
        self,
        log: &LogId,
        commits: Vec<Commit>,
        required_from: Option<LSN>,
    ) -> Result<()> {
        let storage = self.read.storage;
        drop(self);
        let fetched = FetchedCommits { commits, ..FetchedCommits::default() };
        storage
            .store_fetched_commits(log, fetched, required_from)
            .map(|_| ())
    }
}

#[cfg(all(test, feature = "signer-software"))]
mod tests;
