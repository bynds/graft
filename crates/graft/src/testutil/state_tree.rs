//! Small in-memory segment store shared by the format tests and guest workloads.

use std::{cell::Cell, collections::HashMap, io};

use bytes::Bytes;

use crate::core::{
    LogId, SegmentId,
    lsn::LSN,
    state_tree::{Changes, Locator, Root, Segment, Source, TreeError, Update},
};

pub struct Segments {
    pub logs: Vec<LogId>,
    pub data: HashMap<Segment, Bytes>,
    pub reads: Cell<usize>,
    pub bytes_read: Cell<usize>,
    next: LSN,
}

impl Default for Segments {
    fn default() -> Self {
        Self {
            logs: vec![LogId::EMPTY],
            data: HashMap::new(),
            next: LSN::FIRST,
            reads: Cell::default(),
            bytes_read: Cell::default(),
        }
    }
}

impl Segments {
    pub fn apply(&mut self, parent: &Root, changes: &Changes) -> Result<Update, TreeError> {
        let segment = Segment {
            log: self.logs[0].clone(),
            slot: self.next,
            id: SegmentId::EMPTY,
        };
        let update = changes.build(parent, self, segment.clone())?;
        if !update.bytes.is_empty() {
            self.data.insert(segment, update.bytes.clone());
        }
        self.next = self.next.next();
        Ok(update)
    }
}

impl Source for Segments {
    fn logs(&self) -> &[LogId] {
        &self.logs
    }

    fn segment_size(&self, segment: &Segment) -> Option<u64> {
        self.data.get(segment).map(|bytes| bytes.len() as u64)
    }

    fn fetch(&self, locator: &Locator) -> io::Result<Bytes> {
        let segment = self
            .data
            .get(&locator.segment)
            .ok_or(io::ErrorKind::NotFound)?;
        let start = usize::try_from(locator.offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        let end = start
            .checked_add(locator.length as usize)
            .ok_or(io::ErrorKind::InvalidInput)?;
        if end > segment.len() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.reads.set(self.reads.get() + 1);
        self.bytes_read.set(self.bytes_read.get() + end - start);
        Ok(segment.slice(start..end))
    }
}
