// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use std::{
    io::ErrorKind,
    sync::{Arc, OnceLock},
};

#[derive(Debug)]
enum Cause {
    OutOfSpace(ErrorKind),
    Other,
}

/// Publish the reason and the refusal to write together. A later failure
/// (including an error from a journal already torn) cannot replace the first.
#[derive(Clone, Debug, Default)]
pub struct PoisonSignal(Arc<OnceLock<Cause>>);

impl PoisonSignal {
    pub fn is_poisoned(&self) -> bool {
        self.0.get().is_some()
    }

    pub fn check(&self) -> crate::Result<()> {
        match self.0.get() {
            None => Ok(()),
            Some(Cause::Other) => Err(crate::Error::Poisoned),
            Some(Cause::OutOfSpace(kind)) => Err(crate::Error::PoisonedOutOfSpace((*kind).into())),
        }
    }

    pub fn poison(&self) {
        let _ = self.0.set(Cause::Other);
    }

    pub fn poison_with(&self, error: &(dyn std::error::Error + 'static)) {
        let mut source = Some(error);
        while let Some(err) = source {
            if let Some(io) = err.downcast_ref::<std::io::Error>() {
                if matches!(io.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) {
                    let _ = self.0.set(Cause::OutOfSpace(io.kind()));
                    return;
                }
                break;
            }
            source = err.source();
        }
        self.poison();
    }
}

/// RAII guard to catch panics in background workers and poison a database
#[derive(Clone)]
pub struct PoisonDart(PoisonSignal);

impl PoisonDart {
    pub fn new(signal: PoisonSignal) -> Self {
        Self(signal)
    }

    pub fn poison_with(&self, error: &crate::Error) {
        self.0.poison_with(error);
    }
}

impl Drop for PoisonDart {
    fn drop(&mut self) {
        if std::thread::panicking() {
            log::error!("Poisoning database because of panic in background worker");
            self.0.poison();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Database, Error, KeyspaceCreateOptions, PersistMode};

    #[test]
    fn full_disk_refuses_writes_until_reopen() -> crate::Result<()> {
        for kind in [ErrorKind::StorageFull, ErrorKind::QuotaExceeded] {
            let dir = tempfile::tempdir()?;
            {
                let db = Database::builder(&dir).open()?;
                let ks = db.keyspace("test", KeyspaceCreateOptions::default)?;
                ks.insert("key", "saved")?;
                db.persist(PersistMode::SyncAll)?;

                // A flush fails before the next cache write. The worker then
                // exits, and other workers may encounter secondary errors.
                let worker = PoisonDart::new(db.is_poisoned.clone());
                worker.poison_with(&Error::Storage(lsm_tree::Error::Io(kind.into())));
                db.is_poisoned.poison();
                let mut batch = db.batch();
                batch.insert(&ks, "key", "batch");
                for result in [
                    ks.insert("key", "new"),
                    ks.remove("key"),
                    ks.clear(),
                    batch.commit(),
                    db.persist(PersistMode::SyncAll),
                ] {
                    let err = result.expect_err("the store must refuse writes");
                    assert!(err.is_out_of_space());
                    assert!(matches!(err, Error::PoisonedOutOfSpace(e) if e.kind() == kind));
                }
                assert_eq!(b"saved", &*ks.get("key")?.expect("readable"));
            }

            let db = Database::builder(&dir).open()?;
            let ks = db.keyspace("test", KeyspaceCreateOptions::default)?;
            assert_eq!(b"saved", &*ks.get("key")?.expect("still durable"));
            ks.insert("key", "new")?;
        }
        Ok(())
    }

    #[test]
    fn later_disk_errors_do_not_hide_a_different_failure() {
        let signal = PoisonSignal::default();
        signal.poison_with(&std::io::Error::from(ErrorKind::InvalidData));
        signal.poison_with(&std::io::Error::from(ErrorKind::StorageFull));
        assert!(matches!(signal.check(), Err(Error::Poisoned)));
        assert!(!Error::Poisoned.is_out_of_space());
    }
}
