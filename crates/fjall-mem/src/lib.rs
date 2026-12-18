//! An in-memory stand-in for the subset of the [fjall] 3.x API that Graft
//! uses, for targets fjall (via lsm-tree) does not build for, such as
//! `wasm32-wasip1`.
//!
//! Semantics kept: named keyspaces, atomic write batches, snapshot-isolated
//! reads (a [`Snapshot`] never observes writes made after it was taken), and
//! ordered iteration (forward and backward) over ranges and prefixes.
//!
//! Semantics NOT kept: nothing is ever written to disk. [`Database::builder`]
//! ignores its path, and data is lost when the last handle is dropped. The
//! `PersistMode` / `durability` requests are accepted and ignored because
//! there is nothing to persist to. Do not use this where durability matters.
//!
//! [fjall]: https://docs.rs/fjall

use std::{
    collections::{BTreeMap, HashMap},
    marker::PhantomData,
    ops::{Bound, Deref, RangeBounds},
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;

pub type Result<T> = std::result::Result<T, Error>;

/// Errors. The in-memory store has no I/O, so only lock poisoning can fail.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Poisoned,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Poisoned => f.write_str("in-memory store lock poisoned"),
        }
    }
}

impl std::error::Error for Error {}

/// An immutable, cheaply clonable byte string (same role as `fjall::Slice`).
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slice(Bytes);

impl Slice {
    pub fn new(bytes: &[u8]) -> Self {
        Slice(Bytes::copy_from_slice(bytes))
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
impl std::borrow::Borrow<[u8]> for Slice {
    fn borrow(&self) -> &[u8] {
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
        Slice(Bytes::from(v))
    }
}
impl From<&Vec<u8>> for Slice {
    fn from(v: &Vec<u8>) -> Self {
        Slice::new(v)
    }
}
impl From<&str> for Slice {
    fn from(v: &str) -> Self {
        Slice::new(v.as_bytes())
    }
}
impl From<&String> for Slice {
    fn from(v: &String) -> Self {
        Slice::new(v.as_bytes())
    }
}
impl<const N: usize> From<[u8; N]> for Slice {
    fn from(v: [u8; N]) -> Self {
        Slice::new(&v)
    }
}
impl<const N: usize> From<&[u8; N]> for Slice {
    fn from(v: &[u8; N]) -> Self {
        Slice::new(v)
    }
}
impl From<Bytes> for Slice {
    fn from(v: Bytes) -> Self {
        Slice(v)
    }
}
impl From<Slice> for Bytes {
    fn from(v: Slice) -> Self {
        v.0
    }
}
impl PartialEq<[u8]> for Slice {
    fn eq(&self, other: &[u8]) -> bool {
        self.0[..] == *other
    }
}
impl PartialEq<&[u8]> for Slice {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0[..] == **other
    }
}

pub type UserKey = Slice;
pub type UserValue = Slice;
pub type KvPair = (UserKey, UserValue);

/// Accepted for API compatibility; ignored (nothing is persisted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistMode {
    Buffer,
    SyncData,
    SyncAll,
}

/// Accepted for API compatibility; ignored.
#[derive(Debug, Clone, Default)]
pub struct KvSeparationOptions;

/// Accepted for API compatibility; ignored.
#[derive(Debug, Clone, Default)]
pub struct KeyspaceCreateOptions;

impl KeyspaceCreateOptions {
    pub fn with_kv_separation(self, _opts: Option<KvSeparationOptions>) -> Self {
        self
    }
}

/// All versions of one key, oldest first: `(seqno, value or tombstone)`.
type Versions = Vec<(u64, Option<Slice>)>;

#[derive(Default)]
struct Tree {
    map: BTreeMap<Slice, Versions>,
}

struct KeyspaceInner {
    tree: RwLock<Tree>,
}

/// A named keyspace.
#[derive(Clone)]
pub struct Keyspace {
    inner: Arc<KeyspaceInner>,
    db: Arc<DbInner>,
}

impl AsRef<Keyspace> for Keyspace {
    fn as_ref(&self) -> &Keyspace {
        self
    }
}

struct DbInner {
    keyspaces: Mutex<HashMap<String, Arc<KeyspaceInner>>>,
    /// Sequence number of the newest committed write.
    seqno: AtomicU64,
    /// Serializes writers so a batch publishes atomically.
    write_lock: Mutex<()>,
    open_snapshots: AtomicUsize,
}

#[derive(Clone)]
pub struct Database {
    inner: Arc<DbInner>,
}

pub struct DatabaseBuilder<O> {
    _phantom: PhantomData<O>,
}

impl<O> DatabaseBuilder<O> {
    /// Ignored: the store is always temporary.
    pub fn temporary(self, _flag: bool) -> Self {
        self
    }
}

impl DatabaseBuilder<Database> {
    pub fn open(self) -> Result<Database> {
        Ok(Database {
            inner: Arc::new(DbInner {
                keyspaces: Mutex::new(HashMap::new()),
                seqno: AtomicU64::new(0),
                write_lock: Mutex::new(()),
                open_snapshots: AtomicUsize::new(0),
            }),
        })
    }
}

impl Database {
    /// The path is ignored: this store is purely in memory.
    pub fn builder(_path: impl AsRef<Path>) -> DatabaseBuilder<Database> {
        DatabaseBuilder { _phantom: PhantomData }
    }

    pub fn keyspace(
        &self,
        name: &str,
        create_options: impl FnOnce() -> KeyspaceCreateOptions,
    ) -> Result<Keyspace> {
        let mut map = self.inner.keyspaces.lock().map_err(|_| Error::Poisoned)?;
        let inner = match map.get(name) {
            Some(ks) => ks.clone(),
            None => {
                let _ = create_options();
                let ks = Arc::new(KeyspaceInner { tree: RwLock::new(Tree::default()) });
                map.insert(name.to_string(), ks.clone());
                ks
            }
        };
        Ok(Keyspace { inner, db: self.inner.clone() })
    }

    pub fn snapshot(&self) -> Snapshot {
        self.inner.open_snapshots.fetch_add(1, Ordering::SeqCst);
        Snapshot {
            db: self.inner.clone(),
            seqno: self.inner.seqno.load(Ordering::SeqCst),
        }
    }

    pub fn batch(&self) -> OwnedWriteBatch {
        OwnedWriteBatch { db: self.inner.clone(), ops: Vec::new() }
    }
}

fn apply(db: &DbInner, ops: Vec<(Arc<KeyspaceInner>, Slice, Option<Slice>)>) -> Result<()> {
    let _w = db.write_lock.lock().map_err(|_| Error::Poisoned)?;
    let seq = db.seqno.load(Ordering::SeqCst) + 1;
    // With no open snapshot, only the newest version can ever be read.
    let prune = db.open_snapshots.load(Ordering::SeqCst) == 0;
    // Hold every affected tree's write lock until all ops are applied and the
    // new seqno is published, so a reader never sees half a batch.
    let mut guards: Vec<(*const KeyspaceInner, std::sync::RwLockWriteGuard<'_, Tree>)> = Vec::new();
    let ops_ref: Vec<_> = ops.iter().collect();
    // Acquire in pointer order to stay deadlock-free with other batches
    // (writers are serialized by write_lock anyway).
    let mut uniq: Vec<&Arc<KeyspaceInner>> = ops_ref.iter().map(|o| &o.0).collect();
    uniq.sort_by_key(|k| Arc::as_ptr(k) as usize);
    uniq.dedup_by_key(|k| Arc::as_ptr(k) as usize);
    for ks in uniq {
        let g = ks.tree.write().map_err(|_| Error::Poisoned)?;
        guards.push((Arc::as_ptr(ks), g));
    }
    for (ks, key, val) in &ops {
        let g = guards
            .iter_mut()
            .find(|(p, _)| *p == Arc::as_ptr(ks))
            .map(|(_, g)| g)
            .expect("guard acquired");
        let versions = g.map.entry(key.clone()).or_default();
        if prune {
            versions.clear();
        }
        versions.push((seq, val.clone()));
    }
    db.seqno.store(seq, Ordering::SeqCst);
    drop(guards);
    Ok(())
}

impl Keyspace {
    pub fn insert<K: Into<UserKey>, V: Into<UserValue>>(&self, key: K, value: V) -> Result<()> {
        apply(
            &self.db,
            vec![(self.inner.clone(), key.into(), Some(value.into()))],
        )
    }

    pub fn remove<K: Into<UserKey>>(&self, key: K) -> Result<()> {
        apply(&self.db, vec![(self.inner.clone(), key.into(), None)])
    }
}

/// An atomic multi-keyspace write batch.
pub struct OwnedWriteBatch {
    db: Arc<DbInner>,
    ops: Vec<(Arc<KeyspaceInner>, Slice, Option<Slice>)>,
}

impl OwnedWriteBatch {
    /// Accepted and ignored: nothing is persisted.
    pub fn durability(self, _mode: Option<PersistMode>) -> Self {
        self
    }

    pub fn insert<K: Into<UserKey>, V: Into<UserValue>>(
        &mut self,
        ks: &Keyspace,
        key: K,
        value: V,
    ) {
        self.ops
            .push((ks.inner.clone(), key.into(), Some(value.into())));
    }

    pub fn remove<K: Into<UserKey>>(&mut self, ks: &Keyspace, key: K) {
        self.ops.push((ks.inner.clone(), key.into(), None));
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn commit(self) -> Result<()> {
        if self.ops.is_empty() {
            return Ok(());
        }
        apply(&self.db, self.ops)
    }
}

/// A consistent point-in-time view.
pub struct Snapshot {
    db: Arc<DbInner>,
    seqno: u64,
}

impl Clone for Snapshot {
    fn clone(&self) -> Self {
        self.db.open_snapshots.fetch_add(1, Ordering::SeqCst);
        Snapshot { db: self.db.clone(), seqno: self.seqno }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        self.db.open_snapshots.fetch_sub(1, Ordering::SeqCst);
    }
}

fn visible(versions: &Versions, seqno: u64) -> Option<&Slice> {
    versions
        .iter()
        .rev()
        .find(|(s, _)| *s <= seqno)
        .and_then(|(_, v)| v.as_ref())
}

/// An already-resolved entry, same role as `fjall::Guard`.
pub struct Guard(KvPair);

impl Guard {
    pub fn into_inner(self) -> Result<KvPair> {
        Ok(self.0)
    }
    pub fn key(self) -> Result<UserKey> {
        Ok(self.0.0)
    }
    pub fn value(self) -> Result<UserValue> {
        Ok(self.0.1)
    }
    pub fn size(self) -> Result<u32> {
        Ok(self.0.1.len() as u32)
    }
}

/// A snapshot-consistent iterator. The matching entries are resolved when the
/// iterator is created.
pub struct Iter {
    inner: std::vec::IntoIter<KvPair>,
}

impl Iterator for Iter {
    type Item = Guard;
    fn next(&mut self) -> Option<Guard> {
        self.inner.next().map(Guard)
    }
}
impl DoubleEndedIterator for Iter {
    fn next_back(&mut self) -> Option<Guard> {
        self.inner.next_back().map(Guard)
    }
}

pub trait Readable {
    fn get<K: AsRef<[u8]>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        key: K,
    ) -> Result<Option<UserValue>>;

    fn contains_key<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, key: K) -> Result<bool> {
        Ok(self.get(keyspace, key)?.is_some())
    }

    fn first_key_value(&self, keyspace: impl AsRef<Keyspace>) -> Option<Guard> {
        self.iter(keyspace).next()
    }

    fn last_key_value(&self, keyspace: impl AsRef<Keyspace>) -> Option<Guard> {
        self.iter(keyspace).next_back()
    }

    fn iter(&self, keyspace: impl AsRef<Keyspace>) -> Iter {
        self.range::<&[u8], _>(keyspace, ..)
    }

    fn range<K: AsRef<[u8]>, R: RangeBounds<K>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        range: R,
    ) -> Iter;

    fn prefix<K: AsRef<[u8]>>(&self, keyspace: impl AsRef<Keyspace>, prefix: K) -> Iter {
        let prefix = prefix.as_ref();
        let start = Bound::Included(prefix.to_vec());
        let end = match prefix_successor(prefix) {
            Some(s) => Bound::Excluded(s),
            None => Bound::Unbounded,
        };
        self.range(keyspace, (start, end))
    }
}

/// Smallest byte string greater than every string starting with `prefix`.
fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut v = prefix.to_vec();
    while let Some(last) = v.pop() {
        if last != 0xff {
            v.push(last + 1);
            return Some(v);
        }
    }
    None
}

fn to_bound(b: Bound<&impl AsRef<[u8]>>) -> Bound<Vec<u8>> {
    match b {
        Bound::Included(k) => Bound::Included(k.as_ref().to_vec()),
        Bound::Excluded(k) => Bound::Excluded(k.as_ref().to_vec()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

impl Readable for Snapshot {
    fn get<K: AsRef<[u8]>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        key: K,
    ) -> Result<Option<UserValue>> {
        let tree = keyspace
            .as_ref()
            .inner
            .tree
            .read()
            .map_err(|_| Error::Poisoned)?;
        Ok(tree
            .map
            .get(key.as_ref())
            .and_then(|v| visible(v, self.seqno))
            .cloned())
    }

    fn range<K: AsRef<[u8]>, R: RangeBounds<K>>(
        &self,
        keyspace: impl AsRef<Keyspace>,
        range: R,
    ) -> Iter {
        let bounds = (to_bound(range.start_bound()), to_bound(range.end_bound()));
        // BTreeMap::range panics on start > end (or equal excluded bounds);
        // fjall yields an empty iterator, so do the same.
        let empty = match (&bounds.0, &bounds.1) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a), Bound::Excluded(b))
            | (Bound::Excluded(a), Bound::Included(b))
            | (Bound::Excluded(a), Bound::Excluded(b)) => a >= b,
            _ => false,
        };
        let mut out = Vec::new();
        if !empty {
            // A poisoned lock yields an empty iterator only if a writer
            // panicked mid-write; surface that loudly instead.
            let tree = keyspace
                .as_ref()
                .inner
                .tree
                .read()
                .expect("in-memory store lock poisoned");
            for (k, v) in tree.map.range::<[u8], _>((
                bounds.0.as_ref().map(|v| v.as_slice()),
                bounds.1.as_ref().map(|v| v.as_slice()),
            )) {
                if let Some(val) = visible(v, self.seqno) {
                    out.push((k.clone(), val.clone()));
                }
            }
        }
        Iter { inner: out.into_iter() }
    }
}
