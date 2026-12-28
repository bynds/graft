// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use crate::{flush::Task, keyspace::WeakKeyspace, Keyspace};

pub struct FlushManager {
    sender: flume::Sender<WeakKeyspace>,
    receiver: flume::Receiver<WeakKeyspace>,
}

impl FlushManager {
    pub fn new() -> Self {
        let (tx, rx) = flume::unbounded();

        Self {
            sender: tx,
            receiver: rx,
        }
    }

    pub fn len(&self) -> usize {
        self.receiver.len()
    }

    pub fn clear(&self) {
        let _ = self.receiver.drain().count();
    }

    pub fn enqueue(&self, keyspace: &Keyspace) {
        self.sender.send(keyspace.downgrade()).ok();
    }

    /// The next task whose keyspace is still there. The memtables of others are gone.
    pub fn dequeue(&self) -> Option<Task> {
        loop {
            let keyspace = self.receiver.try_recv().ok()?;
            if let Some(keyspace) = keyspace.upgrade() {
                return Some(Task { keyspace });
            }
        }
    }
}
