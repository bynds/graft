//! EXPERIMENT: an in-memory stand-in for the subset of the `fjall` 3.x API
//! that `graft::local::fjall_storage` uses, so that Graft can be built for
//! targets (wasm32-wasip1) where the real fjall / lsm-tree cannot be.
//!
//! Semantics kept from fjall:
//! - keyspaces are ordered maps of byte-string keys (lexicographic order)
//! - a [`Snapshot`] is a point-in-time, immutable view
//! - a [`OwnedWriteBatch`] is applied atomically
//!
//! Semantics NOT kept (documented stubs):
//! - nothing is persisted. `PersistMode`/`durability` are accepted and ignored
//!   (the store is volatile by design; nothing is lost that was ever durable).
//! - `Database::builder(path)`: `path` is ignored.
//! - `KeyspaceCreateOptions` / `KvSeparationOptions` are accepted and ignored.
//! - Snapshots are copy-on-write clones of the keyspace map: a write that
//!   happens while any snapshot of that keyspace is alive copies the whole
//!   map (O(n)). Fine for a small read-mostly client, not for big stores.

use std::{
    collections::BTreeMap,
    ops::{Bound, Deref, RangeBounds},
    path::Path,
    sync::Arc,
};

use parking_lot::RwLock;

/// An immutable, cheaply clonable byte string (fjall's `Slice`).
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

/// Eagerly collected, double-ended iterator.
pub struct Iter {
    inner: std::vec::IntoIter<(Vec<u8>, Slice)>,
}

impl Iterator for Iter {
    type Item = Guard;
    fn next(&mut self) -> Option<Guard> {
        self.inner
            .next()
            .map(|(k, v)| Guard { key: Slice::from(k), value: v })
    }
}
impl DoubleEndedIterator for Iter {
    fn next_back(&mut self) -> Option<Guard> {
        self.inner
            .next_back()
            .map(|(k, v)| Guard { key: Slice::from(k), value: v })
    }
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
    fn view(&self, ks: &Keyspace) -> &Arc<Map> {
        self.views
            .get(&ks.id())
            .expect("keyspace was created after this snapshot was taken")
    }
}

impl Readable for Snapshot {
    fn get<K: AsRef<[u8]>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        key: K,
    ) -> Result<Option<UserValue>> {
        Ok(self.view(keyspace.as_ref()).get(key.as_ref()).cloned())
    }

    fn contains_key<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, key: K) -> Result<bool> {
        Ok(self.view(keyspace.as_ref()).contains_key(key.as_ref()))
    }

    fn iter(&self, keyspace: impl AsRef<Keyspace>) -> Iter {
        let v: Vec<_> = self
            .view(keyspace.as_ref())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Iter { inner: v.into_iter() }
    }

    fn range<K: AsRef<[u8]>, R: RangeBounds<K>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        range: R,
    ) -> Iter {
        let (start, end) = (bound_ref(range.start_bound()), bound_ref(range.end_bound()));
        // BTreeMap::range panics on start > end (or equal excluded bounds);
        // an empty/inverted range is simply empty.
        let inverted = match (start, end) {
            (Bound::Included(s) | Bound::Excluded(s), Bound::Included(e)) => s > e,
            (Bound::Included(s) | Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
            _ => false,
        };
        if inverted {
            return Iter { inner: Vec::new().into_iter() };
        }
        let v: Vec<_> = self
            .view(keyspace.as_ref())
            .range::<[u8], _>((start, end))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Iter { inner: v.into_iter() }
    }

    fn prefix<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, prefix: K) -> Iter {
        let prefix = prefix.as_ref();
        let v: Vec<_> = self
            .view(keyspace.as_ref())
            .range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Iter { inner: v.into_iter() }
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
