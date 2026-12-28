//! What a workload did to its files, in order.
//!
//! Paths are relative to the root that was traced and use `/`. A trace is the
//! whole input of an exploration: the same trace, crash point and disk state
//! give the same image, byte for byte.

use std::{
    fs::File,
    io::{self, BufWriter},
    path::Path,
};

use serde::{Deserialize, Serialize};

use crate::script::{Mark, Plan};

pub type FileId = u32;

/// A range of [`Trace::data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blob {
    pub start: usize,
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Target {
    File(FileId),
    Dir(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Event {
    /// A new, empty file.
    Create {
        path: String,
        file: FileId,
    },
    Mkdir {
        path: String,
    },
    Write {
        file: FileId,
        offset: u64,
        data: Blob,
    },
    /// Also makes a file longer.
    SetLen {
        file: FileId,
        len: u64,
    },
    Rename {
        from: String,
        to: String,
    },
    Link {
        from: String,
        to: String,
    },
    Unlink {
        path: String,
    },
    Rmdir {
        path: String,
    },
    /// A sync covers what had been done when it began, once it has ended.
    SyncBegin {
        sync: u32,
        target: Target,
    },
    SyncEnd {
        sync: u32,
    },
    /// The workload says how far it is.
    Mark(Mark),
}

/// Something that was there, and durable, before the trace began.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Base {
    Dir(String),
    File {
        path: String,
        file: FileId,
        len: u64,
        /// The parts that are not zero, by offset.
        parts: Vec<(u64, Blob)>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trace {
    pub plan: Plan,
    pub base: Vec<Base>,
    pub events: Vec<Event>,
    #[serde(skip)]
    pub data: Vec<u8>,
}

impl Trace {
    pub fn bytes(&self, blob: Blob) -> &[u8] {
        &self.data[blob.start..blob.start + blob.len]
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let file = BufWriter::new(File::create(dir.join("trace.json"))?);
        serde_json::to_writer(file, self)?;
        std::fs::write(dir.join("trace.bin"), &self.data)
    }

    pub fn load(dir: &Path) -> io::Result<Self> {
        // Ids can only be read from borrowed text.
        let text = std::fs::read(dir.join("trace.json"))?;
        let mut trace: Self = serde_json::from_slice(&text)?;
        trace.data = std::fs::read(dir.join("trace.bin"))?;
        Ok(trace)
    }
}
