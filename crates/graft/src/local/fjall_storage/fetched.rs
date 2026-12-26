//! Verifies fetched commits and stores them.
//!
//! Verification reads the log as it is stored but does not lock the store,
//! because it can take long. Before the commits are written, the lock is taken
//! and everything the verification depended on is compared. If any of it
//! changed, the commits are verified again.

use std::{borrow::Cow, collections::BTreeSet, sync::atomic::Ordering};

use super::{
    FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard, StoredCommit,
    fjall_typed::ReadableExt, log_trust::LogIntegrity,
};
use crate::{
    LogicalErr,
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

struct Rejected {
    err: FjallStorageErr,
    /// The lowest LSN in the run with verified leaf hashes, if that is to be
    /// remembered although nothing is stored.
    verified_from: Option<LSN>,
}

impl FjallStorage {
    /// Verifies one step of a fetch and stores it, as a whole or not at all.
    /// `required_from` can demand leaf hashes earlier than the log does.
    ///
    /// If a step of an unsigned log is refused, the boundary of the leaf hashes
    /// that did verify is kept, so that a later fetch cannot accept a commit
    /// without them there.
    pub(crate) fn store_fetched_commits(
        &self,
        log: &LogId,
        fetched: FetchedCommits,
        required_from: Option<LSN>,
    ) -> Result<StoreOutcome> {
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
            let verified = self.read().verify_fetched(
                log,
                &run,
                checked,
                &refetched,
                required_from,
                forgotten,
            );
            let verified = match verified {
                Ok(verified) => verified,
                Err(Rejected { err, verified_from }) => {
                    if verified_from.is_some() {
                        self.read_write().keep_boundary(log, verified_from)?;
                    }
                    return Err(err);
                }
            };
            #[cfg(test)]
            self.run_before_store_hook();
            let writer = self.read_write();
            let forgotten = self.forgotten.load(Ordering::SeqCst);
            if writer.read.basis(log, forgotten)? == verified.basis {
                return writer.store_verified(log, run, verified);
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

    /// Verifies the commits in `run`, of which the first `checked` were
    /// verified on their own by an earlier step.
    fn verify_fetched(
        &self,
        log: &LogId,
        run: &[Commit],
        checked: usize,
        refetched: &[Commit],
        required_from: Option<LSN>,
        forgotten: u64,
    ) -> std::result::Result<Verified, Rejected> {
        let mut verified_from = None;
        self.verify_fetched_inner(
            log,
            run,
            checked,
            refetched,
            required_from,
            forgotten,
            &mut verified_from,
        )
        .map_err(|err| Rejected { err, verified_from })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_fetched_inner(
        &self,
        log: &LogId,
        run: &[Commit],
        checked: usize,
        refetched: &[Commit],
        required_from: Option<LSN>,
        forgotten: u64,
        verified_from: &mut Option<LSN>,
    ) -> Result<Verified> {
        // The commit that this client wrote was allowed when it was recorded. It
        // may be the one that makes the log a signed one.
        if !self.is_own_trust_commit(log, run)? {
            self.check_fetch(log)?;
        }
        let basis = self.basis(log, forgotten)?;
        let integrity = self.integrity_or_legacy(log)?;
        let observed = run
            .iter()
            .chain(refetched)
            .filter(|commit| commit.establishes_leaf_hash_boundary())
            .map(|commit| commit.lsn)
            .min();
        let required_from = [integrity.leaf_hash_min_lsn, observed, required_from]
            .into_iter()
            .flatten()
            .min();
        // Every LSN that a checkpoint list in this step names. The fetch hands
        // over each of these commits as well.
        let referenced: BTreeSet<LSN> = run
            .iter()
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

        let head = self
            .latest_header(log)?
            .map(|stored| stored.header.as_predecessor());
        let head_lsn = head.as_ref().map(|head| head.lsn);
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
        for (index, commit) in run.iter().enumerate() {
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
                    return Err(non_contiguous(log, previous, commit.lsn));
                }
                check_checkpoint(commit)?;
                verifier.accept(index, commit, index < checked)?;
            }
            note_verified(commit);
        }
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
            known: verifier.known,
            observed,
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
    fn accept(&mut self, index: usize, commit: &Commit, checked: bool) -> Result<()> {
        match self.mode {
            LogMode::Signed { .. } => self.accept_signed(commit)?,
            _ if commit.is_v2() => self.accept_genesis(index, commit)?,
            // Without leaf hashes it depends on `required_from` whether the
            // commit is acceptable, and that may be lower now.
            _ if checked && !commit.leaf_hashes.is_empty() => {}
            _ => commit.verify_leaf_index(self.required_from)?,
        }
        self.previous = Some(commit.as_predecessor());
        Ok(())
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

    fn accept_signed(&mut self, commit: &Commit) -> Result<()> {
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
        trust.advance(commit, previous, |lsn| match find(run, lsn) {
            Some(other) => Ok(other.commit_hash.clone()),
            None => reader.commit_hash_at(log, lsn),
        })?;
        self.trust = Some(trust);
        Ok(())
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
        batch.commit()
    }

    fn store_verified(
        &self,
        log: &LogId,
        mut run: Vec<Commit>,
        verified: Verified,
    ) -> Result<StoreOutcome> {
        let Verified {
            basis,
            known,
            observed,
            required_from,
            mut mode,
            trust,
        } = verified;
        let mut batch = self.read.storage.batch();
        self.stage_landed_trust(&mut batch, log, &run, &mut mode)?;
        let new = run.split_off(known.min(run.len()));
        let head = basis.head.map(|(lsn, _)| lsn);
        if matches!(mode, LogMode::Expecting { .. }) {
            return Ok(StoreOutcome { stored: 0, head, held: new });
        }
        let stored = new.len();
        let head = new.last().map(|commit| commit.lsn).or(head);
        self.update_log_integrity(&mut batch, log, |record| {
            record.observe_boundary(observed);
            record.mode = mode;
        })?;
        for commit in new {
            let has_binding = commit.establishes_leaf_hash_boundary()
                || required_from.is_some_and(|min| commit.lsn >= min);
            batch.store_commit(commit, has_binding);
        }
        if let Some(trust) = trust {
            batch.write_trust_head(log, trust);
        }
        batch.commit()?;
        Ok(StoreOutcome { stored, head, held: Vec::new() })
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
