//! Measure encoded node bytes using committed images from bundled SQLite.
//! cargo run -p graft-power-loss --example state_tree

use std::fs;

use graft::{
    core::{
        PageCount, PageIdx,
        page::{PAGESIZE, Page},
        state_tree::{Changes, Fanout, Root},
    },
    testutil::state_tree::Segments,
};
use rusqlite::Connection;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Run {
    root: Root,
    store: Segments,
    sizes: Vec<usize>,
    reads: Vec<usize>,
    bytes_read: Vec<usize>,
    nodes: usize,
}

impl Run {
    fn new(fanout: Fanout) -> Self {
        Self {
            root: Root::empty(fanout, PageCount::ZERO),
            store: Segments::default(),
            sizes: Vec::new(),
            reads: Vec::new(),
            bytes_read: Vec::new(),
            nodes: 0,
        }
    }

    fn push(&mut self, changes: &Changes) -> Result<()> {
        self.store.reads.set(0);
        self.store.bytes_read.set(0);
        let update = self.store.apply(&self.root, changes)?;
        self.reads.push(self.store.reads.get());
        self.bytes_read.push(self.store.bytes_read.get());
        self.sizes.push(update.bytes.len() - update.frame_bytes);
        self.nodes += update.nodes;
        self.root = update.root;
        Ok(())
    }

    fn report(&mut self, workload: &str) -> Result<()> {
        self.root.verify(&self.store)?;
        self.sizes.sort_unstable();
        self.reads.sort_unstable();
        self.bytes_read.sort_unstable();
        let n = self.sizes.len();
        println!(
            "{workload},{},{},{n},{},{},{},{},{},{},{}",
            self.root.fanout.width(),
            self.root.count.to_u32(),
            self.root.fanout.height(self.root.count),
            self.nodes,
            self.sizes.iter().sum::<usize>(),
            self.sizes[n / 2],
            self.sizes[(n * 95).div_ceil(100) - 1],
            self.reads[n / 2],
            self.bytes_read[n / 2]
        );
        self.sizes.clear();
        self.reads.clear();
        self.bytes_read.clear();
        self.nodes = 0;
        Ok(())
    }
}

fn compare(before: &[u8], after: &[u8]) -> Changes {
    let size = PAGESIZE.as_usize();
    assert!(after.starts_with(b"SQLite format 3\0") && after.len().is_multiple_of(size));
    assert_eq!(u16::from_be_bytes([after[16], after[17]]) as usize, size);
    let mut changes = Changes::new(PageCount::new((before.len() / size) as u32));
    changes.resize(PageCount::new((after.len() / size) as u32));
    for (slot, page) in after.chunks_exact(size).enumerate() {
        if before.get(slot * size..(slot + 1) * size) != Some(page) {
            changes.write(
                PageIdx::must_new(slot as u32 + 1),
                Page::from_buf(page).unwrap(),
            );
        }
    }
    changes
}

fn main() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("workload.sqlite");
    let mut db = Connection::open(&path)?;
    db.execute_batch(
        "PRAGMA page_size=4096;
        PRAGMA journal_mode=DELETE;
        CREATE TABLE t(id INTEGER PRIMARY KEY, value INTEGER, padding BLOB);
        WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<16384)
        INSERT INTO t SELECT n, 0, zeroblob(850) FROM ids;",
    )?;
    let mut runs = [Fanout::Sixteen, Fanout::SixtyFour, Fanout::TwoFiftySix].map(Run::new);
    let mut before = fs::read(&path)?;
    println!(
        "workload,fanout,pages,commits,height,nodes,total_bytes,median_bytes,p95_bytes,median_reads,median_read_bytes"
    );
    let initial = compare(&[], &before);
    for run in &mut runs {
        run.push(&initial)?;
        run.report("initial")?;
    }
    for (workload, count, stride) in [
        ("single", 1, 7919),
        ("nearby", 16, 1),
        ("scattered", 16, 7919),
    ] {
        for i in 0..100 {
            let tx = db.transaction()?;
            for j in 0..count {
                let key = 1 + (i * 6271 + j * stride) % 16384;
                tx.execute("UPDATE t SET value=value+1 WHERE id=?1", [key])?;
            }
            tx.commit()?;
            let after = fs::read(&path)?;
            let changes = compare(&before, &after);
            for run in &mut runs {
                run.push(&changes)?;
            }
            before = after;
        }
        for run in &mut runs {
            run.report(workload)?;
        }
    }
    Ok(())
}
