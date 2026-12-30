//! What is noted about single commits, as keys of the keyspace `meta` without a value.
//!
//! They have no keyspace of their own. A store that has not got one yet could not be
//! opened while the disk is full, and nothing here is needed to open it.

use bytestring::ByteString;

use super::{FjallStorageErr, ReadGuard, fjall_typed::ReadableExt};
use crate::core::{LogId, logref::LogRef, lsn::LSN};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// The commit in the local log of a fork is a copy of one of a remote log. That is
/// also where its segment is.
const COPIED_FROM: &str = "copied-from";
/// The commit has no leaf hashes on the remote either.
const NO_HASHES: &str = "no-leaf-hashes";

fn key(kind: &str, commit: &LogRef) -> String {
    format!("{kind}/{}/{}/", commit.log.serialize(), commit.lsn.to_u64())
}

pub(super) fn copied_from(copy: &LogRef, origin: &LogRef) -> ByteString {
    let origin = format!("{}/{}", origin.log.serialize(), origin.lsn.to_u64());
    (key(COPIED_FROM, copy) + &origin).into()
}

#[cfg_attr(target_family = "wasm", allow(dead_code))]
pub(super) fn no_hashes(commit: &LogRef) -> ByteString {
    key(NO_HASHES, commit).into()
}

fn parse_origin(note: &str) -> Option<LogRef> {
    let mut parts = note.rsplit('/');
    let lsn: u64 = parts.next()?.parse().ok()?;
    let log: LogId = parts.next()?.parse().ok()?;
    Some(LogRef::new(log, LSN::try_from(lsn).ok()?))
}

impl ReadGuard<'_> {
    /// The notes that begin with `start`, which ends with a slash.
    fn notes(&self, start: String) -> impl Iterator<Item = Result<ByteString>> {
        // The character after the slash.
        let end = format!("{}0", start.trim_end_matches('/'));
        let range = ByteString::from(start)..=ByteString::from(end);
        self.snapshot.range(&self.ks().meta, range).keys()
    }

    /// Everything that is noted about the commits of a log.
    pub(super) fn notes_about(&self, log: &LogId) -> impl Iterator<Item = Result<ByteString>> {
        [COPIED_FROM, NO_HASHES]
            .into_iter()
            .flat_map(|kind| self.notes(format!("{kind}/{}/", log.serialize())))
    }

    /// What `copy` is a copy of, if that was noted.
    pub(super) fn noted_origin(&self, copy: &LogRef) -> Result<Option<LogRef>> {
        let note = self.notes(key(COPIED_FROM, copy)).next().transpose()?;
        Ok(note.and_then(|note| parse_origin(&note)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::fjall_storage::FjallStorage;

    #[test]
    fn notes_are_found_by_their_commit() {
        let storage = FjallStorage::open_temporary().unwrap();
        let (copy, other, origin) = (LogId::random(), LogId::random(), LogId::random());
        let at = |log: &LogId, lsn| LogRef::new(log.clone(), LSN::new(lsn));
        for note in [
            copied_from(&at(&copy, 1), &at(&origin, 7)),
            copied_from(&at(&copy, 11), &at(&origin, 8)),
            copied_from(&at(&other, 1), &at(&origin, 9)),
            no_hashes(&at(&copy, 2)),
        ] {
            storage.ks.meta.insert(note, ()).unwrap();
        }
        let reader = storage.read();
        let found = |commit: LogRef| reader.noted_origin(&commit).unwrap();
        assert_eq!(found(at(&copy, 1)), Some(at(&origin, 7)));
        assert_eq!(found(at(&copy, 11)), Some(at(&origin, 8)));
        assert_eq!(found(at(&other, 1)), Some(at(&origin, 9)));
        assert_eq!(found(at(&copy, 2)), None);
        assert_eq!(reader.notes_about(&copy).count(), 3);
        assert_eq!(reader.notes_about(&other).count(), 1);
        assert_eq!(reader.notes_about(&origin).count(), 0);
        drop(reader);
        storage.read_write().log_forget(&copy).unwrap();
        assert_eq!(storage.read().notes_about(&copy).count(), 0);
        assert_eq!(storage.read().notes_about(&other).count(), 1);
    }
}
