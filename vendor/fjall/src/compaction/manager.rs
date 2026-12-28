// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use crate::{keyspace::WeakKeyspace, Keyspace};
use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard},
};

/// The keyspaces that may need a compaction.
///
/// A request stays here until a worker takes it, so it cannot get lost, as a message can
/// for which there is no space in the queue. Messages only wake workers.
#[derive(Default)]
pub struct CompactionManager(Mutex<State>);

#[derive(Default)]
struct State {
    /// Each keyspace is in here once, with how often it is to be compacted.
    requests: VecDeque<(WeakKeyspace, usize)>,
    /// How many workers take requests until there are none.
    active: usize,
}

impl CompactionManager {
    #[expect(clippy::expect_used)]
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("lock is poisoned")
    }

    /// Requests that a keyspace is compacted, by up to so many workers at once. More than
    /// that is of no use, as each does what is due when it begins.
    pub fn request(&self, keyspace: &Keyspace, times: usize) {
        let mut state = self.state();
        let mut requests = state.requests.iter_mut();
        if let Some((_, open)) = requests.find(|(other, _)| other.id == keyspace.id) {
            *open = times.max(*open);
        } else {
            state.requests.push_back((keyspace.downgrade(), times));
        }
    }

    /// A worker is going to take requests. It must call [`next`](Self::next) until there is
    /// none.
    pub fn begin(&self) {
        self.state().active += 1;
    }

    pub fn next(&self) -> Option<Keyspace> {
        let mut state = self.state();
        while let Some((keyspace, times)) = state.requests.pop_front() {
            // Nobody needs one that is gone.
            let Some(found) = keyspace.upgrade() else {
                continue;
            };
            if times > 1 {
                state.requests.push_back((keyspace, times - 1));
            }
            return Some(found);
        }
        state.active -= 1;
        None
    }

    /// Whether a worker has to be woken: there are requests, and not all of the `workers`
    /// that compact look for them anyway.
    pub fn needs(&self, workers: usize) -> bool {
        let state = self.state();
        !state.requests.is_empty() && state.active < workers
    }

    pub fn clear(&self) {
        self.state().requests.clear();
    }
}
