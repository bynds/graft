//! An in-memory stand-in for the subset of the `fjall` 3.x API that
//! `graft::local::fjall_storage` uses, so that Graft can be built for targets
//! (`wasm32-wasip1`) where the real fjall / lsm-tree cannot be. Graft aliases
//! this crate to the name `fjall` on those targets; see `docs/wasm.md`.
//!
//! Semantics kept from fjall:
//! - keyspaces are ordered maps of byte-string keys (lexicographic order)
//! - a [`Snapshot`] is a point-in-time, immutable view
//! - an [`OwnedWriteBatch`] is applied atomically with respect to snapshots
//! - iterators are lazy and double-ended: each step is one `O(log n)` lookup
//!
//! Semantics not kept:
//! - Nothing is persisted. `PersistMode` / `durability` are accepted and
//!   ignored, and so is the path given to [`Database::builder`]: every
//!   database starts empty and is lost when it is dropped.
//! - `KeyspaceCreateOptions` / `KvSeparationOptions` are accepted and ignored.
//!
//! # Cost of snapshots
//!
//! A keyspace is an `Arc<BTreeMap>` and a snapshot holds a clone of that
//! `Arc` for every keyspace. Taking a snapshot is therefore cheap, but the
//! first write to a keyspace while any snapshot or iterator of it is alive
//! copies that keyspace's whole map (`Arc::make_mut`): `O(n)` time and, until
//! the snapshot is dropped, twice the memory for its keys (values are
//! reference counted and not copied). Later writes are in place until the
//! next snapshot is taken. A write batch pays this once per keyspace it
//! touches, not once per operation. This suits a read-mostly client with a
//! small store; a workload that interleaves many snapshots and writes over a
//! large keyspace would need a persistent (structurally shared) map instead.

use std::{
    collections::BTreeMap,
    ops::{Bound, Deref, RangeBounds},
    path::Path,
    sync::Arc,
};

use parking_lot::RwLock;

/// An immutable, cheaply cloneable byte string (fjall's `Slice`).
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slice(bytes::Bytes);

impl Slice {
    pub fn new(bytes: &[u8]) -> Self {
        Slice(bytes::Bytes::copy_from_slice(bytes))
    }
}
impl std::fmt::Debug for Slice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slice({:02x?})", &self.0[..])
    }
}
impl Deref for Slice {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl AsRef<[u8]> for Slice {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl From<&[u8]> for Slice {
    fn from(v: &[u8]) -> Self {
        Slice::new(v)
    }
}
impl From<Vec<u8>> for Slice {
    fn from(v: Vec<u8>) -> Self {
        Slice(v.into())
    }
}
impl From<bytes::Bytes> for Slice {
    fn from(v: bytes::Bytes) -> Self {
        Slice(v)
    }
}
impl From<Slice> for bytes::Bytes {
    fn from(v: Slice) -> Self {
        v.0
    }
}

pub type UserKey = Slice;
pub type UserValue = Slice;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("fjall-mem: {0}")]
    Unsupported(&'static str),
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy)]
pub enum PersistMode {
    Buffer,
    SyncData,
    SyncAll,
}

#[derive(Debug, Clone, Default)]
pub struct KvSeparationOptions {
    _ignored: (),
}

#[derive(Debug, Clone, Default)]
pub struct KeyspaceCreateOptions {
    _ignored: (),
}

impl KeyspaceCreateOptions {
    #[must_use]
    pub fn with_kv_separation(self, _opts: Option<KvSeparationOptions>) -> Self {
        self
    }
}

type Map = BTreeMap<Vec<u8>, Slice>;

#[derive(Default)]
struct Inner {
    keyspaces: RwLock<BTreeMap<String, Keyspace>>,
}

#[derive(Clone)]
pub struct Database {
    inner: Arc<Inner>,
}

pub struct DatabaseBuilder<T> {
    _marker: std::marker::PhantomData<T>,
}

impl Database {
    /// `path` is ignored: the database is in memory only.
    pub fn builder<P: AsRef<Path>>(_path: P) -> DatabaseBuilder<Database> {
        DatabaseBuilder { _marker: std::marker::PhantomData }
    }

    pub fn keyspace(
        &self,
        name: &str,
        _opts: impl FnOnce() -> KeyspaceCreateOptions,
    ) -> Result<Keyspace> {
        let mut all = self.inner.keyspaces.write();
        Ok(all.entry(name.to_string()).or_default().clone())
    }

    pub fn snapshot(&self) -> Snapshot {
        // Hold the registry lock so the cut is consistent across keyspaces
        // relative to batch commits (which also take it).
        let all = self.inner.keyspaces.read();
        let views = all
            .values()
            .map(|ks| (ks.id(), ks.data.read().clone()))
            .collect();
        Snapshot { views }
    }

    pub fn batch(&self) -> OwnedWriteBatch {
        OwnedWriteBatch { db: self.clone(), ops: Vec::new() }
    }
}

impl DatabaseBuilder<Database> {
    #[must_use]
    pub fn temporary(self, _temporary: bool) -> Self {
        self
    }
    pub fn open(self) -> Result<Database> {
        Ok(Database { inner: Arc::new(Inner::default()) })
    }
}

/// A keyspace: shared handle to a copy-on-write ordered map.
#[derive(Clone, Default)]
pub struct Keyspace {
    data: Arc<RwLock<Arc<Map>>>,
}

impl AsRef<Keyspace> for Keyspace {
    fn as_ref(&self) -> &Keyspace {
        self
    }
}

impl Keyspace {
    fn id(&self) -> usize {
        Arc::as_ptr(&self.data) as usize
    }
    pub fn insert<K: Into<UserKey>, V: Into<UserValue>>(&self, key: K, value: V) -> Result<()> {
        let (k, v): (Slice, Slice) = (key.into(), value.into());
        let mut guard = self.data.write();
        Arc::make_mut(&mut guard).insert(k.as_ref().to_vec(), v);
        Ok(())
    }
    pub fn remove<K: Into<UserKey>>(&self, key: K) -> Result<()> {
        let k: Slice = key.into();
        let mut guard = self.data.write();
        Arc::make_mut(&mut guard).remove(k.as_ref());
        Ok(())
    }
}

pub struct Guard {
    key: Slice,
    value: Slice,
}

impl Guard {
    pub fn into_inner(self) -> Result<(UserKey, UserValue)> {
        Ok((self.key, self.value))
    }
    pub fn key(self) -> Result<UserKey> {
        Ok(self.key)
    }
    pub fn value(self) -> Result<UserValue> {
        Ok(self.value)
    }
}

/// A lazy, double-ended iterator over one range of a snapshot's view.
///
/// It shares the snapshot's map and holds the bounds of the entries not yet
/// yielded. Each step is one ordered lookup (`O(log n)`) and clones one
/// entry, so taking only the first or last entry of a large range does not
/// visit the rest of it.
pub struct Iter {
    map: Arc<Map>,
    /// Bounds of the entries still to be yielded. `None` once exhausted.
    remaining: Option<OwnedBounds>,
}

type OwnedBounds = (Bound<Vec<u8>>, Bound<Vec<u8>>);

/// `BTreeMap::range` panics when the start is after the end, or when both
/// bounds exclude the same key. Such a range holds nothing.
fn is_empty_range(start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s) | Bound::Excluded(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e)) => s >= e,
        (Bound::Unbounded, _) | (_, Bound::Unbounded) => false,
    }
}

fn bound_slice(bound: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    match bound {
        Bound::Included(k) => Bound::Included(k.as_slice()),
        Bound::Excluded(k) => Bound::Excluded(k.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

fn bound_owned(bound: Bound<&[u8]>) -> Bound<Vec<u8>> {
    match bound {
        Bound::Included(k) => Bound::Included(k.to_vec()),
        Bound::Excluded(k) => Bound::Excluded(k.to_vec()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

impl Iter {
    fn new(map: Arc<Map>, start: Bound<&[u8]>, end: Bound<&[u8]>) -> Self {
        let remaining =
            (!is_empty_range(start, end)).then(|| (bound_owned(start), bound_owned(end)));
        Iter { map, remaining }
    }

    fn empty() -> Self {
        Iter { map: Arc::default(), remaining: None }
    }

    /// Yields the entry at the front (or back) of what remains and moves
    /// that bound past it.
    fn step(&mut self, back: bool) -> Option<Guard> {
        let (start, end) = self.remaining.as_mut()?;
        let mut range = self
            .map
            .range::<[u8], _>((bound_slice(start), bound_slice(end)));
        let entry = if back {
            range.next_back()
        } else {
            range.next()
        };
        let Some((key, value)) = entry else {
            self.remaining = None;
            return None;
        };
        // The yielded key lies inside the remaining bounds, so excluding it
        // at one end never puts the start after the end. The bounds can
        // become `(Excluded(k), Excluded(k))` only by yielding `k` from
        // both ends, which cannot happen: once one end excludes it, it is
        // no longer in the range.
        let moved = Bound::Excluded(key.clone());
        let guard = Guard {
            key: Slice::new(key),
            value: value.clone(),
        };
        if back {
            *end = moved;
        } else {
            *start = moved;
        }
        if is_empty_range(bound_slice(start), bound_slice(end)) {
            self.remaining = None;
        }
        Some(guard)
    }
}

impl Iterator for Iter {
    type Item = Guard;
    fn next(&mut self) -> Option<Guard> {
        self.step(false)
    }
}
impl DoubleEndedIterator for Iter {
    fn next_back(&mut self) -> Option<Guard> {
        self.step(true)
    }
}

/// The smallest byte string greater than every string that starts with
/// `prefix`: the prefix with its trailing `0xFF` bytes removed and the last
/// remaining byte incremented. `None` if there is none (the prefix is empty
/// or all `0xFF`), in which case a prefix scan runs to the end of the map.
fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&byte| byte != 0xFF)?;
    let mut successor = prefix[..=last].to_vec();
    successor[last] += 1;
    Some(successor)
}

pub struct Snapshot {
    /// keyed by keyspace identity (pointer of its shared cell)
    views: BTreeMap<usize, Arc<Map>>,
}

fn bound_ref<K: AsRef<[u8]>>(b: Bound<&K>) -> Bound<&[u8]> {
    match b {
        Bound::Included(k) => Bound::Included(k.as_ref()),
        Bound::Excluded(k) => Bound::Excluded(k.as_ref()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

pub trait Readable {
    fn get<K: AsRef<[u8]>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        key: K,
    ) -> Result<Option<UserValue>>;
    fn contains_key<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, key: K) -> Result<bool>;
    fn iter(&self, keyspace: impl AsRef<Keyspace>) -> Iter;
    fn range<K: AsRef<[u8]>, R: RangeBounds<K>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        range: R,
    ) -> Iter;
    fn prefix<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, prefix: K) -> Iter;
}

impl Snapshot {
    /// `None` for a keyspace created after this snapshot was taken: it had
    /// no entries then, so the snapshot sees it as empty.
    fn view(&self, ks: &Keyspace) -> Option<&Arc<Map>> {
        self.views.get(&ks.id())
    }
}

impl Readable for Snapshot {
    fn get<K: AsRef<[u8]>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        key: K,
    ) -> Result<Option<UserValue>> {
        Ok(self
            .view(keyspace.as_ref())
            .and_then(|map| map.get(key.as_ref()).cloned()))
    }

    fn contains_key<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, key: K) -> Result<bool> {
        Ok(self
            .view(keyspace.as_ref())
            .is_some_and(|map| map.contains_key(key.as_ref())))
    }

    fn iter(&self, keyspace: impl AsRef<Keyspace>) -> Iter {
        self.range::<&[u8], _>(keyspace, ..)
    }

    fn range<K: AsRef<[u8]>, R: RangeBounds<K>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        range: R,
    ) -> Iter {
        let Some(map) = self.view(keyspace.as_ref()) else {
            return Iter::empty();
        };
        Iter::new(
            map.clone(),
            bound_ref(range.start_bound()),
            bound_ref(range.end_bound()),
        )
    }

    fn prefix<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, prefix: K) -> Iter {
        let Some(map) = self.view(keyspace.as_ref()) else {
            return Iter::empty();
        };
        let prefix = prefix.as_ref();
        let successor = prefix_successor(prefix);
        let end = match &successor {
            Some(successor) => Bound::Excluded(successor.as_slice()),
            None => Bound::Unbounded,
        };
        Iter::new(map.clone(), Bound::Included(prefix), end)
    }
}

enum Op {
    Insert(Keyspace, Slice, Slice),
    Remove(Keyspace, Slice),
}

pub struct OwnedWriteBatch {
    db: Database,
    ops: Vec<Op>,
}

impl OwnedWriteBatch {
    pub fn insert<K: Into<UserKey>, V: Into<UserValue>>(
        &mut self,
        ks: &Keyspace,
        key: K,
        value: V,
    ) {
        self.ops
            .push(Op::Insert(ks.clone(), key.into(), value.into()));
    }
    pub fn remove<K: Into<UserKey>>(&mut self, ks: &Keyspace, key: K) {
        self.ops.push(Op::Remove(ks.clone(), key.into()));
    }
    #[must_use]
    pub fn durability(self, _mode: Option<PersistMode>) -> Self {
        self
    }
    /// Applies all ops atomically with respect to `Database::snapshot`.
    pub fn commit(self) -> Result<()> {
        // Registry write lock excludes concurrent `snapshot()` (read lock),
        // making the whole batch appear atomically.
        let _registry = self.db.inner.keyspaces.write();
        for op in self.ops {
            match op {
                Op::Insert(ks, k, v) => ks.insert(k, v)?,
                Op::Remove(ks, k) => ks.remove(k)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Database {
        Database::builder("ignored").temporary(true).open().unwrap()
    }

    fn ks(db: &Database, name: &str) -> Keyspace {
        db.keyspace(name, KeyspaceCreateOptions::default).unwrap()
    }

    fn fill(ks: &Keyspace, keys: &[&[u8]]) {
        for key in keys {
            ks.insert(*key, *key).unwrap();
        }
    }

    fn keys(iter: impl Iterator<Item = Guard>) -> Vec<Vec<u8>> {
        iter.map(|guard| guard.key().unwrap().to_vec()).collect()
    }

    fn owned(keys: &[&[u8]]) -> Vec<Vec<u8>> {
        keys.iter().map(|k| k.to_vec()).collect()
    }

    #[test]
    fn keys_are_ordered_lexicographically_as_bytes() {
        let db = db();
        let ks = ks(&db, "a");
        // Inserted out of order. A shorter key sorts before its extensions,
        // and bytes compare unsigned (0x80 and 0xFF after 0x7F).
        fill(
            &ks,
            &[b"b", &[0xFF], b"a\x00", b"", &[0x80], b"ab", b"a", &[0x7F]],
        );
        let want = owned(&[b"", b"a", b"a\x00", b"ab", b"b", &[0x7F], &[0x80], &[0xFF]]);
        assert_eq!(keys(db.snapshot().iter(&ks)), want);
    }

    #[test]
    fn get_contains_overwrite_and_remove() {
        let db = db();
        let ks = ks(&db, "a");
        ks.insert(b"k".as_slice(), b"v1".as_slice()).unwrap();
        ks.insert(b"k".as_slice(), b"v2".as_slice()).unwrap();
        let snapshot = db.snapshot();
        assert_eq!(&*snapshot.get(&ks, b"k").unwrap().unwrap(), b"v2");
        assert!(snapshot.contains_key(&ks, b"k").unwrap());
        assert!(snapshot.get(&ks, b"missing").unwrap().is_none());
        assert!(!snapshot.contains_key(&ks, b"missing").unwrap());
        assert_eq!(snapshot.iter(&ks).count(), 1);

        // Removing a key that is not there is not an error and changes nothing.
        ks.remove(b"missing".as_slice()).unwrap();
        ks.remove(b"k".as_slice()).unwrap();
        ks.remove(b"k".as_slice()).unwrap();
        let snapshot = db.snapshot();
        assert!(snapshot.get(&ks, b"k").unwrap().is_none());
        assert_eq!(snapshot.iter(&ks).count(), 0);
    }

    #[test]
    fn guard_accessors_return_the_entry() {
        let db = db();
        let ks = ks(&db, "a");
        ks.insert(b"k".as_slice(), b"v".as_slice()).unwrap();
        let snapshot = db.snapshot();
        let (k, v) = snapshot.iter(&ks).next().unwrap().into_inner().unwrap();
        assert_eq!((&*k, &*v), (b"k".as_slice(), b"v".as_slice()));
        assert_eq!(&*snapshot.iter(&ks).next().unwrap().key().unwrap(), b"k");
        assert_eq!(&*snapshot.iter(&ks).next().unwrap().value().unwrap(), b"v");
    }

    #[test]
    fn keyspaces_are_independent_and_shared_by_name() {
        let db = db();
        let (a, b) = (ks(&db, "a"), ks(&db, "b"));
        a.insert(b"k".as_slice(), b"in a".as_slice()).unwrap();
        let snapshot = db.snapshot();
        assert!(snapshot.contains_key(&a, b"k").unwrap());
        assert!(!snapshot.contains_key(&b, b"k").unwrap());
        // Opening the same name again gives the same keyspace.
        let again = ks(&db, "a");
        assert_eq!(&*snapshot.get(&again, b"k").unwrap().unwrap(), b"in a");
    }

    #[test]
    fn range_bounds() {
        let db = db();
        let ks = ks(&db, "a");
        fill(&ks, &[b"a", b"b", b"c", b"d", b"e"]);
        let s = db.snapshot();
        let (b, d): (&[u8], &[u8]) = (b"b", b"d");

        assert_eq!(keys(s.range(&ks, b..=d)), owned(&[b"b", b"c", b"d"]));
        assert_eq!(keys(s.range(&ks, b..d)), owned(&[b"b", b"c"]));
        assert_eq!(keys(s.range(&ks, b..)), owned(&[b"b", b"c", b"d", b"e"]));
        assert_eq!(keys(s.range(&ks, ..d)), owned(&[b"a", b"b", b"c"]));
        assert_eq!(keys(s.range(&ks, ..=d)), owned(&[b"a", b"b", b"c", b"d"]));
        assert_eq!(keys(s.range::<&[u8], _>(&ks, ..)).len(), 5);
        assert_eq!(
            keys(s.range::<&[u8], _>(&ks, (Bound::Excluded(b), Bound::Included(d)))),
            owned(&[b"c", b"d"])
        );
        assert_eq!(
            keys(s.range::<&[u8], _>(&ks, (Bound::Excluded(b), Bound::Excluded(d)))),
            owned(&[b"c"])
        );
        // Bounds that are not keys themselves.
        let (lo, hi): (&[u8], &[u8]) = (b"aa", b"dd");
        assert_eq!(keys(s.range(&ks, lo..=hi)), owned(&[b"b", b"c", b"d"]));
        // A single key.
        assert_eq!(keys(s.range(&ks, b..=b)), owned(&[b"b"]));
    }

    #[test]
    fn inverted_and_empty_ranges_are_empty() {
        let db = db();
        let ks = ks(&db, "a");
        fill(&ks, &[b"a", b"b", b"c", b"d"]);
        let s = db.snapshot();
        let (b, c, d): (&[u8], &[u8], &[u8]) = (b"b", b"c", b"d");

        assert_eq!(s.range(&ks, d..=b).count(), 0);
        assert_eq!(s.range(&ks, d..b).count(), 0);
        assert_eq!(s.range(&ks, b..b).count(), 0);
        for (start, end) in [
            (Bound::Excluded(b), Bound::Excluded(b)),
            (Bound::Excluded(b), Bound::Included(b)),
            (Bound::Excluded(b), Bound::Excluded(c)),
            (Bound::Excluded(d), Bound::Included(b)),
            (Bound::Excluded(d), Bound::Excluded(b)),
        ] {
            let range = || s.range::<&[u8], _>(&ks, (start, end));
            assert_eq!(range().count(), 0, "{start:?} {end:?}");
            assert_eq!(range().rev().count(), 0);
        }
        // A range outside the stored keys, and any range of an empty keyspace.
        let (y, z): (&[u8], &[u8]) = (b"y", b"z");
        assert_eq!(s.range(&ks, y..=z).count(), 0);
        let empty = super::tests::ks(&db, "empty");
        let s = db.snapshot();
        assert_eq!(s.range(&empty, b..=d).count(), 0);
        assert_eq!(s.iter(&empty).count(), 0);
        assert_eq!(s.prefix(&empty, b).count(), 0);
        assert!(s.iter(&empty).next_back().is_none());
    }

    #[test]
    fn prefix_scans() {
        let db = db();
        let ks = ks(&db, "a");
        fill(
            &ks,
            &[
                b"a",
                b"ab",
                b"ab\x00",
                b"ab\xff",
                b"ab\xff\xff",
                b"ac",
                b"b",
                &[0xFE, 0xFF],
                &[0xFF],
                &[0xFF, 0x00],
                &[0xFF, 0xFF],
                &[0xFF, 0xFF, 0x01],
            ],
        );
        let s = db.snapshot();
        assert_eq!(
            keys(s.prefix(&ks, b"ab")),
            owned(&[b"ab", b"ab\x00", b"ab\xff", b"ab\xff\xff"])
        );
        assert_eq!(keys(s.prefix(&ks, b"ac")), owned(&[b"ac"]));
        assert_eq!(s.prefix(&ks, b"ad").count(), 0);
        // The prefix itself need not be a key.
        assert_eq!(
            keys(s.prefix(&ks, b"ab\xff")),
            owned(&[b"ab\xff", b"ab\xff\xff"])
        );
        // A prefix ending in 0xFF: its successor carries into the byte before.
        assert_eq!(keys(s.prefix(&ks, [0xFE, 0xFF])), owned(&[&[0xFE, 0xFF]]));
        // A prefix of only 0xFF bytes has no successor: the scan runs to the
        // end of the keyspace.
        assert_eq!(
            keys(s.prefix(&ks, [0xFF])),
            owned(&[&[0xFF], &[0xFF, 0x00], &[0xFF, 0xFF], &[0xFF, 0xFF, 0x01]])
        );
        assert_eq!(
            keys(s.prefix(&ks, [0xFF, 0xFF])),
            owned(&[&[0xFF, 0xFF], &[0xFF, 0xFF, 0x01]])
        );
        assert_eq!(
            keys(s.prefix(&ks, [0xFF, 0xFF]).rev()),
            owned(&[&[0xFF, 0xFF, 0x01], &[0xFF, 0xFF]])
        );
        // The empty prefix matches everything.
        assert_eq!(s.prefix(&ks, b"").count(), 12);
        // Reverse prefix scan: last match first.
        assert_eq!(
            keys(s.prefix(&ks, b"ab").rev()),
            owned(&[b"ab\xff\xff", b"ab\xff", b"ab\x00", b"ab"])
        );
        assert_eq!(
            &*s.prefix(&ks, b"a").next_back().unwrap().key().unwrap(),
            b"ac"
        );
    }

    #[test]
    fn reverse_and_double_ended_iteration() {
        let db = db();
        let ks = ks(&db, "a");
        fill(&ks, &[b"a", b"b", b"c", b"d", b"e"]);
        let s = db.snapshot();
        assert_eq!(
            keys(s.iter(&ks).rev()),
            owned(&[b"e", b"d", b"c", b"b", b"a"])
        );
        let (b, d): (&[u8], &[u8]) = (b"b", b"d");
        assert_eq!(keys(s.range(&ks, b..=d).rev()), owned(&[b"d", b"c", b"b"]));
        assert_eq!(keys(s.range(&ks, b..d).rev()), owned(&[b"c", b"b"]));

        // Both ends, meeting in the middle: every entry exactly once.
        let mut iter = s.iter(&ks);
        let seen = vec![
            iter.next().unwrap().key().unwrap().to_vec(),
            iter.next_back().unwrap().key().unwrap().to_vec(),
            iter.next().unwrap().key().unwrap().to_vec(),
            iter.next_back().unwrap().key().unwrap().to_vec(),
            iter.next_back().unwrap().key().unwrap().to_vec(),
        ];
        assert_eq!(seen, owned(&[b"a", b"e", b"b", b"d", b"c"]));
        // Exhausted from both ends, and it stays exhausted.
        assert!(iter.next().is_none());
        assert!(iter.next_back().is_none());
        assert!(iter.next().is_none());

        // The last entry taken from the front leaves nothing at the back.
        let mut iter = s.range(&ks, b..=b);
        assert!(iter.next().is_some());
        assert!(iter.next_back().is_none());
        let mut iter = s.range(&ks, b..=b);
        assert!(iter.next_back().is_some());
        assert!(iter.next().is_none());
    }

    #[test]
    fn a_snapshot_does_not_see_later_writes() {
        let db = db();
        let ks = ks(&db, "a");
        fill(&ks, &[b"a", b"b"]);
        let before = db.snapshot();
        // An iterator opened before the writes keeps its view too.
        let mut open_iter = before.iter(&ks);

        ks.insert(b"c".as_slice(), b"new".as_slice()).unwrap();
        ks.insert(b"a".as_slice(), b"overwritten".as_slice())
            .unwrap();
        ks.remove(b"b".as_slice()).unwrap();
        let mut batch = db.batch();
        batch.insert(&ks, b"d".as_slice(), b"batched".as_slice());
        batch.remove(&ks, b"a".as_slice());
        batch.commit().unwrap();

        assert_eq!(keys(before.iter(&ks)), owned(&[b"a", b"b"]));
        assert_eq!(&*before.get(&ks, b"a").unwrap().unwrap(), b"a");
        assert!(before.contains_key(&ks, b"b").unwrap());
        assert!(!before.contains_key(&ks, b"c").unwrap());
        assert!(!before.contains_key(&ks, b"d").unwrap());
        assert_eq!(keys(before.prefix(&ks, b"")), owned(&[b"a", b"b"]));
        assert_eq!(&*open_iter.next().unwrap().value().unwrap(), b"a");
        assert_eq!(&*open_iter.next().unwrap().key().unwrap(), b"b");
        assert!(open_iter.next().is_none());

        let after = db.snapshot();
        assert_eq!(keys(after.iter(&ks)), owned(&[b"c", b"d"]));
    }

    #[test]
    fn a_keyspace_created_after_a_snapshot_is_empty_in_it() {
        let db = db();
        let before = db.snapshot();
        let ks = ks(&db, "late");
        ks.insert(b"k".as_slice(), b"v".as_slice()).unwrap();
        assert!(before.get(&ks, b"k").unwrap().is_none());
        assert!(!before.contains_key(&ks, b"k").unwrap());
        assert_eq!(before.iter(&ks).count(), 0);
        assert_eq!(before.prefix(&ks, b"k").count(), 0);
        assert!(db.snapshot().contains_key(&ks, b"k").unwrap());
    }

    #[test]
    fn a_batch_is_applied_in_order_across_keyspaces_and_only_on_commit() {
        let db = db();
        let (a, b) = (ks(&db, "a"), ks(&db, "b"));
        a.insert(b"gone".as_slice(), b"x".as_slice()).unwrap();

        let mut batch = db.batch();
        batch.insert(&a, b"k".as_slice(), b"first".as_slice());
        batch.insert(&a, b"k".as_slice(), b"second".as_slice());
        batch.insert(&b, b"k".as_slice(), b"other".as_slice());
        batch.remove(&a, b"gone".as_slice());
        batch.remove(&a, b"never existed".as_slice());
        batch.insert(&b, b"temp".as_slice(), b"x".as_slice());
        batch.remove(&b, b"temp".as_slice());

        // Nothing is visible until the batch commits.
        let pending = db.snapshot();
        assert!(!pending.contains_key(&a, b"k").unwrap());
        assert!(!pending.contains_key(&b, b"k").unwrap());
        assert!(pending.contains_key(&a, b"gone").unwrap());

        batch
            .durability(Some(PersistMode::SyncAll))
            .commit()
            .unwrap();

        // A snapshot taken before the commit sees none of it; one taken
        // after sees all of it, in both keyspaces.
        assert!(!pending.contains_key(&a, b"k").unwrap());
        assert!(pending.contains_key(&a, b"gone").unwrap());
        let done = db.snapshot();
        assert_eq!(&*done.get(&a, b"k").unwrap().unwrap(), b"second");
        assert_eq!(&*done.get(&b, b"k").unwrap().unwrap(), b"other");
        assert!(!done.contains_key(&a, b"gone").unwrap());
        assert!(!done.contains_key(&b, b"temp").unwrap());

        // A batch that is dropped without commit changes nothing.
        let mut dropped = db.batch();
        dropped.insert(&a, b"dropped".as_slice(), b"x".as_slice());
        drop(dropped);
        assert!(!db.snapshot().contains_key(&a, b"dropped").unwrap());
    }

    /// A snapshot never observes part of a batch: with a writer committing
    /// batches that keep two keyspaces equal, every snapshot sees them equal.
    #[test]
    fn snapshots_see_whole_batches_under_concurrent_commits() {
        let db = db();
        let (a, b) = (ks(&db, "a"), ks(&db, "b"));
        let writer = {
            let (db, a, b) = (db.clone(), a.clone(), b.clone());
            std::thread::spawn(move || {
                for i in 0u32..2000 {
                    let mut batch = db.batch();
                    batch.insert(&a, i.to_be_bytes().as_slice(), b"x".as_slice());
                    batch.insert(&b, i.to_be_bytes().as_slice(), b"x".as_slice());
                    if i >= 10 {
                        batch.remove(&a, (i - 10).to_be_bytes().as_slice());
                        batch.remove(&b, (i - 10).to_be_bytes().as_slice());
                    }
                    batch.commit().unwrap();
                }
            })
        };
        while !writer.is_finished() {
            let s = db.snapshot();
            assert_eq!(keys(s.iter(&a)), keys(s.iter(&b)));
        }
        writer.join().unwrap();
        let s = db.snapshot();
        assert_eq!(s.iter(&a).count(), 10);
        assert_eq!(keys(s.iter(&a)), keys(s.iter(&b)));
    }
}
