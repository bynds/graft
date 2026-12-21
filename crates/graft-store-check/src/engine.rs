//! The same operations on fjall and on `fjall-mem`, which have the same API.

use crate::steps::{KEYSPACES, STEP_KEY, STEP_KEYSPACE};

pub type Entry = (Vec<u8>, Vec<u8>);
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

macro_rules! engine {
    ($name:ident, $krate:ident, $keyspace_options:expr) => {
        pub struct $name {
            db: $krate::Database,
            keyspaces: Vec<$krate::Keyspace>,
        }

        impl $name {
            pub fn open(path: &str) -> Result<Self> {
                let db = $krate::Database::builder(path).open()?;
                let keyspaces = (0..KEYSPACES)
                    .map(|index| db.keyspace(&format!("ks{index}"), || $keyspace_options(index)))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok(Self { db, keyspaces })
            }

            pub fn apply(&mut self, write: &crate::steps::Write) -> Result<()> {
                use crate::steps::Op;
                if !write.batched {
                    for op in &write.ops {
                        match op {
                            Op::Insert { keyspace, key, value } => {
                                self.keyspaces[*keyspace].insert(&key[..], &value[..])?
                            }
                            Op::Remove { keyspace, key } => {
                                self.keyspaces[*keyspace].remove(&key[..])?
                            }
                        }
                    }
                    return Ok(());
                }
                let mut batch = self.db.batch();
                if write.synced {
                    batch = batch.durability(Some($krate::PersistMode::SyncAll));
                }
                for op in &write.ops {
                    match op {
                        Op::Insert { keyspace, key, value } => {
                            batch.insert(&self.keyspaces[*keyspace], &key[..], &value[..])
                        }
                        Op::Remove { keyspace, key } => {
                            batch.remove(&self.keyspaces[*keyspace], &key[..])
                        }
                    }
                }
                Ok(batch.commit()?)
            }

            pub fn snapshot(&self) -> $krate::Snapshot {
                self.db.snapshot()
            }

            pub fn scan(&self, keyspace: usize) -> Result<Vec<Entry>> {
                use $krate::Readable;
                entries!(self.db.snapshot().iter(&self.keyspaces[keyspace]))
            }

            pub fn view_digest(&self, view: &$krate::Snapshot) -> Result<String> {
                use $krate::Readable;
                let mut hasher = blake3::Hasher::new();
                for keyspace in &self.keyspaces {
                    let entries: Vec<Entry> = entries!(view.iter(keyspace))?;
                    hasher.update(&(entries.len() as u64).to_le_bytes());
                    for (key, value) in entries {
                        hasher.update(&(key.len() as u64).to_le_bytes());
                        hasher.update(&key);
                        hasher.update(&(value.len() as u64).to_le_bytes());
                        hasher.update(&value);
                    }
                }
                Ok(hasher.finalize().to_hex().to_string())
            }
        }
    };
}

macro_rules! entries {
    ($iter:expr) => {
        $iter
            .map(|guard| {
                let (key, value) = guard.into_inner()?;
                Ok((key.to_vec(), value.to_vec()))
            })
            .collect::<Result<Vec<Entry>>>()
    };
}

/// Small memtables, so a short run flushes and compacts many times.
fn store_options(keyspace: usize) -> fjall::KeyspaceCreateOptions {
    let options = fjall::KeyspaceCreateOptions::default().max_memtable_size(24 * 1024);
    if keyspace == 1 {
        options.with_kv_separation(Some(fjall::KvSeparationOptions::default()))
    } else {
        options
    }
}

engine!(Store, fjall, store_options);
engine!(Model, fjall_mem, |_| {
    fjall_mem::KeyspaceCreateOptions::default()
});

impl Store {
    /// The number of the last step written, 0 for a new store.
    pub fn step(&self) -> Result<u64> {
        let value = self.get(STEP_KEYSPACE, STEP_KEY)?;
        Ok(value.map_or(0, |value| {
            u64::from_be_bytes(value.try_into().expect("8 bytes"))
        }))
    }

    pub fn get(&self, keyspace: usize, key: &[u8]) -> Result<Option<Vec<u8>>> {
        use fjall::Readable;
        let value = self.db.snapshot().get(&self.keyspaces[keyspace], key)?;
        Ok(value.map(|value| value.to_vec()))
    }

    pub fn scan_rev(&self, keyspace: usize) -> Result<Vec<Entry>> {
        use fjall::Readable;
        entries!(self.db.snapshot().iter(&self.keyspaces[keyspace]).rev())
    }

    pub fn range(&self, keyspace: usize, first: &[u8], last: &[u8]) -> Result<Vec<Entry>> {
        use fjall::Readable;
        let range = first.to_vec()..=last.to_vec();
        entries!(self.db.snapshot().range(&self.keyspaces[keyspace], range))
    }

    pub fn compacted(&self) -> bool {
        self.db.compactions_completed() > 0
    }
}
