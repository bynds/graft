// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use crate::{
    compaction::worker::run as run_compaction, flush::worker::run as run_flush,
    keyspace::WeakKeyspace, poison::PoisonDart, stats::Stats, supervisor::Supervisor,
};
use lsm_tree::AbstractTree;
use lsm_tree::MemtableId;
use std::{
    borrow::Cow,
    sync::{
        atomic::{
            AtomicUsize,
            Ordering::{Relaxed, Release},
        },
        Arc, Mutex,
    },
    thread::JoinHandle,
};

/// Wakes a worker. What there is to flush and to compact is not in here.
pub enum WorkerMessage {
    Flush,
    Compact,
    Close,
    RotateMemtable(WeakKeyspace, MemtableId),
}

impl std::fmt::Debug for WorkerMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Flush => Cow::Borrowed("WorkerMessage:Flush"),
                Self::Compact => Cow::Borrowed("WorkerMessage:Compact"),
                Self::Close => Cow::Borrowed("WorkerMessage:Close"),
                Self::RotateMemtable(k, memtable_id) =>
                    Cow::Owned(format!("WorkerMessage:Rotate({}, {memtable_id})", k.id)),
            }
        )
    }
}

type WorkerHandle = JoinHandle<Result<(), crate::Error>>;

pub struct WorkerPool {
    thread_handles: Mutex<Vec<WorkerHandle>>,
    pub(crate) rx: flume::Receiver<WorkerMessage>,
    pub(crate) sender: flume::Sender<WorkerMessage>,
}

impl WorkerPool {
    pub fn prepare() -> Self {
        let (sender, rx) = flume::bounded(1_000);

        Self {
            thread_handles: Mutex::default(),
            rx,
            sender,
        }
    }

    pub fn start(
        &self,
        pool_size: usize,
        supervisor: &Supervisor,
        stats: &Arc<Stats>,
        poison_dart: &PoisonDart,
        thread_counter: &Arc<AtomicUsize>,
    ) -> crate::Result<()> {
        log::debug!("Starting worker pool with {pool_size} threads");

        let thread_handles = claim_and_spawn(pool_size, thread_counter, |i| {
            std::thread::Builder::new()
                .name("fjall:worker".to_string())
                .spawn({
                    log::trace!("Starting fjall worker thread #{i}");

                    let worker_state = WorkerState {
                        pool_size,
                        worker_id: i,
                        rx: self.rx.clone(),
                        supervisor: supervisor.clone(),
                        stats: stats.clone(),
                        sender: self.sender.clone(),
                    };

                    let thread_counter = thread_counter.clone();
                    let poison_dart = poison_dart.clone();

                    move || {
                        // The counter must drop on *every* way out of this
                        // thread, not just the graceful one: `Database::drop`
                        // spins on it (`while counter > 0`), so a worker that
                        // returns an error or unwinds would keep the database
                        // closing forever.
                        let _counter_guard = ActiveThreadGuard(thread_counter);

                        // IMPORTANT: These drop before the counter. Whoever drops the
                        // database waits for that, and nobody may have the journal then:
                        // the last one syncs it.
                        let poison_dart = poison_dart;
                        let worker_state = worker_state;

                        loop {
                            match worker_tick(&worker_state) {
                                Ok(should_abort) => {
                                    if should_abort {
                                        log::debug!("Worker #{i} closes because DB is dropping");
                                        return Ok(());
                                    }
                                }
                                Err(e) => {
                                    log::error!("Worker #{i} crashed: {e:?}");
                                    poison_dart.poison_with(&e);
                                    return Err(e);
                                }
                            }
                        }
                    }
                })
        })?;

        *self.thread_handles.lock().expect("lock is poisoned") = thread_handles;

        Ok(())
    }
}

/// Claims one slot in the active thread counter per worker, immediately before
/// that worker is spawned, and hands the slot straight back if the spawn fails.
///
/// Claiming the whole pool up front would leak the slots of the workers that failed
/// spawn never reaches: nothing ever decrements them, because those threads do
/// not exist, and `DatabaseInner::drop` waits for the counter to reach zero.
///
/// The spawn is a parameter so the failure path can be tested without having to
/// exhaust the operating system's thread limit.
fn claim_and_spawn<H, S: FnMut(usize) -> std::io::Result<H>>(
    pool_size: usize,
    thread_counter: &Arc<AtomicUsize>,
    mut spawn: S,
) -> std::io::Result<Vec<H>> {
    (0..pool_size)
        .map(|i| {
            thread_counter.fetch_add(1, Relaxed);

            spawn(i).inspect_err(|_| {
                thread_counter.fetch_sub(1, Relaxed);
            })
        })
        .collect()
}

/// Decrements the pool's active thread counter when a worker thread leaves,
/// whatever the reason: graceful close, error return or unwinding panic.
///
/// `DatabaseInner::drop` waits for this counter to reach zero, so a leaked
/// increment makes closing the database hang forever.
struct ActiveThreadGuard(Arc<AtomicUsize>);

impl Drop for ActiveThreadGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Release);
    }
}

struct WorkerState {
    pool_size: usize,
    worker_id: usize,
    supervisor: Supervisor,
    rx: flume::Receiver<WorkerMessage>,
    sender: flume::Sender<WorkerMessage>,
    stats: Arc<Stats>,
}

/// Makes workers that end take a while.
#[cfg(test)]
static ENDS_SLOWLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
impl Drop for WorkerState {
    fn drop(&mut self) {
        if ENDS_SLOWLY.load(Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

fn worker_tick(ctx: &WorkerState) -> crate::Result<bool> {
    let Ok(item) = ctx.rx.recv() else {
        return Ok(true);
    };

    log::trace!("Worker #{} got message: {item:?}", ctx.worker_id);

    handle_message(ctx, item)
}

/// Runs all currently queued background work on the calling thread.
///
/// Used for the inline maintenance mode (no worker threads). Returns the number
/// of messages handled. Re-entrant calls (e.g. a flush triggering a write) are no-ops.
pub(crate) fn run_pending_inline(
    rx: &flume::Receiver<WorkerMessage>,
    sender: &flume::Sender<WorkerMessage>,
    supervisor: &Supervisor,
    stats: &Arc<Stats>,
) -> crate::Result<usize> {
    use std::cell::Cell;

    thread_local! {
        static RUNNING: Cell<bool> = const { Cell::new(false) };
    }

    if RUNNING.with(Cell::get) {
        return Ok(0);
    }

    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            RUNNING.with(|r| r.set(false));
        }
    }

    RUNNING.with(|r| r.set(true));
    let _reset = Reset;

    let ctx = WorkerState {
        pool_size: 1,
        worker_id: 0,
        supervisor: supervisor.clone(),
        rx: rx.clone(),
        sender: sender.clone(),
        stats: stats.clone(),
    };

    let mut handled = 0;

    while let Ok(item) = rx.try_recv() {
        log::trace!("Inline maintenance got message: {item:?}");

        if matches!(item, WorkerMessage::Close) {
            break;
        }

        handle_message(&ctx, item)?;
        handled += 1;
    }

    Ok(handled)
}

fn handle_message(ctx: &WorkerState, item: WorkerMessage) -> crate::Result<bool> {
    // NOTE: Let one worker prioritize flushing if there are pending flushes
    let only_flushes = ctx.pool_size > 1 && ctx.worker_id == 0;

    // Before anything that takes a while: from now on nobody has to wake this one.
    if !only_flushes && !matches!(item, WorkerMessage::Close) {
        ctx.supervisor.compactions.begin();
    }

    match item {
        WorkerMessage::Close => {
            return Ok(true);
        }
        WorkerMessage::RotateMemtable(keyspace, memtable_id) => {
            if let Some(keyspace) = keyspace.upgrade() {
                log::trace!("acquiring journal lock");
                let journal_writer = keyspace.supervisor.journal.get_writer()?;
                keyspace.inner_rotate_memtable(journal_writer, memtable_id)?;
            }
        }
        // What there is to do is done below.
        WorkerMessage::Flush | WorkerMessage::Compact => {}
    }

    // IMPORTANT: After every message, and all of them. Nobody waits for space in the queue
    // of messages, as a worker that did would wait for itself. So there may be no message
    // for a task, but then the queue was full, and one of those that were in it is handled
    // after this task was added.
    flush_all(ctx)?;

    if only_flushes {
        // The message may have been meant for another one.
        if ctx.supervisor.compactions.needs(ctx.pool_size - 1) {
            ctx.sender.try_send(WorkerMessage::Compact).ok();
        }
        return Ok(false);
    }

    while let Some(keyspace) = ctx.supervisor.compactions.next() {
        let version = keyspace.tree.current_version().id();
        run_compaction(&keyspace, &ctx.supervisor.snapshot_tracker, &ctx.stats)?;
        // There may be more to do, until there is nothing.
        if keyspace.tree.current_version().id() != version {
            ctx.supervisor.compactions.request(&keyspace, 1);
        }
        drop(keyspace);
        flush_all(ctx)?;
    }

    Ok(false)
}

fn flush_all(ctx: &WorkerState) -> crate::Result<()> {
    while let Some(task) = ctx.supervisor.flush_manager.dequeue() {
        flush(ctx, &task)?;
    }
    Ok(())
}

fn flush(ctx: &WorkerState, task: &crate::flush::Task) -> crate::Result<()> {
    let synced_before = {
        log::trace!("acquiring journal lock to maybe rotate journal");
        let mut journal_writer = ctx.supervisor.journal.get_writer()?;

        if journal_writer.pos()? > ctx.supervisor.db_config.journal_rotation_size {
            #[expect(clippy::expect_used)]
            let mut journal_manager = ctx
                .supervisor
                .journal_manager
                .write()
                .expect("lock is poisoned");

            let seqno_map = {
                #[expect(clippy::expect_used)]
                let keyspaces = ctx.supervisor.keyspaces.write().expect("lock is poisoned");

                ctx.supervisor.build_seqno_map(&keyspaces)
            };

            // IMPORTANT: Poison before the journal is unlocked
            journal_manager
                .rotate_journal(&mut journal_writer, seqno_map)
                .inspect_err(|e| task.keyspace.is_poisoned.poison_with(e))?;

            if journal_manager.disk_space_used()
                >= ctx.supervisor.db_config.max_journaling_size_in_bytes
            {
                let stragglers =
                    journal_manager.get_keyspaces_to_flush_for_oldest_journal_eviction();

                for keyspace in stragglers {
                    log::info!("Rotating {:?} to try to reduce journal size", keyspace.name,);
                    keyspace.request_rotation();
                }
            }
        } else {
            // https://github.com/fjall-rs/fjall/issues/329
            //
            // IMPORTANT: Poison before the journal is unlocked
            journal_writer
                .persist(crate::PersistMode::SyncAll)
                .inspect_err(|e| task.keyspace.is_poisoned.poison_with(e))?;
        }

        // IMPORTANT: A memtable that is sealed once the journal is unlocked can
        // have writes that are not synced. If a table with those became durable
        // before the journal, a power loss would leave them without what was
        // written earlier, and batches in part. It has a flush task of its own.
        //
        // Memtables are written to and sealed only with the journal locked.
        task.keyspace.tree.active_memtable().id()
    };

    run_flush(
        task,
        synced_before,
        &ctx.supervisor.write_buffer_size,
        &ctx.supervisor.snapshot_tracker,
        &ctx.stats,
    )?;

    task.keyspace.request_compaction(ctx.pool_size);

    ctx.supervisor
        .journal_manager
        .write()
        .expect("lock is poisoned")
        .maintenance()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Database, Keyspace, KeyspaceCreateOptions};
    use test_log::test;

    // https://github.com/fjall-rs/fjall/pull/303
    #[test]
    fn keyspace_compact_after_startup() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;

        {
            let db = Database::builder(&folder).open()?;

            let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;

            ks.insert("a", "a")?;
            ks.rotate_memtable_and_wait()?;

            ks.insert("a", "a")?;
            ks.rotate_memtable_and_wait()?;

            ks.insert("a", "a")?;
            ks.rotate_memtable_and_wait()?;

            assert!(ks.tree.l0_run_count() > 0);
        }

        {
            let db = Database::builder(&folder)
                .worker_threads_unchecked(0)
                .open()?;

            assert_eq!(
                1,
                db.worker_pool.rx.len(),
                "worker message should be enqueued on startup",
            );
            let item = db.worker_pool.rx.try_recv().expect("should get message");
            assert!(
                matches!(item, WorkerMessage::Compact),
                "worker message should be compaction request",
            );
        }

        Ok(())
    }

    /// The queue of messages is full all the time. The only worker must not wait for space
    /// in it, and must not forget what it could not queue.
    #[test]
    fn full_queue() -> crate::Result<()> {
        use std::{
            sync::atomic::AtomicBool,
            time::{Duration, Instant},
        };

        let folder = tempfile::tempdir()?;
        let db = Database::builder(&folder).worker_threads(1).open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        let other = db.keyspace("other", KeyspaceCreateOptions::default)?;
        let is_done = AtomicBool::new(false);

        let result = std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    while !is_done.load(Relaxed) {
                        let message = WorkerMessage::RotateMemtable(other.downgrade(), 0);
                        db.worker_pool.sender.try_send(message).ok();
                    }
                });
            }
            let flush_all = || -> crate::Result<()> {
                for round in 0..50u8 {
                    ks.insert([round], "x")?;
                    let id = ks.tree.active_memtable().id();
                    let start = Instant::now();
                    // One compaction makes one table of four, or of more.
                    while ks.tree.active_memtable().id() == id
                        || ks.tree.sealed_memtable_count() > 0
                        || ks.tree.l0_run_count() > 4
                    {
                        // By the worker
                        ks.request_rotation();
                        if start.elapsed() > Duration::from_secs(20) {
                            return Err(crate::Error::Poisoned);
                        }
                    }
                }
                Ok(())
            };
            let result = flush_all();
            is_done.store(true, Relaxed);
            if result.is_err() {
                // The worker would never end.
                while db.worker_pool.rx.try_recv().is_ok() {}
            }
            result
        });
        result
    }

    /// A request to compact stays, whether there is space for a message or not.
    #[test]
    fn compaction_request_with_a_full_queue() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        let db = Database::builder(&folder)
            .worker_threads_unchecked(0)
            .open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        while db.worker_pool.sender.try_send(WorkerMessage::Flush).is_ok() {}
        assert!(!db.supervisor.compactions.needs(1));
        ks.request_compaction(2);
        ks.request_compaction(1);
        assert!(db.supervisor.compactions.needs(1));

        db.supervisor.compactions.begin();
        for _ in 0..2 {
            assert!(db.supervisor.compactions.next().is_some());
            assert!(!db.supervisor.compactions.needs(1), "somebody is at it");
        }
        assert!(db.supervisor.compactions.next().is_none());
        assert!(!db.supervisor.compactions.needs(1));
        Ok(())
    }

    /// One request is enough for all that there is to do, on several levels.
    #[test]
    fn compaction_goes_on() -> crate::Result<()> {
        use std::time::{Duration, Instant};

        let folder = tempfile::tempdir()?;
        let options = || {
            let strategy = crate::compaction::Leveled::default().with_table_target_size(2_000);
            KeyspaceCreateOptions::default().compaction_strategy(Arc::new(strategy))
        };
        let mut versions = 0;
        // The first ones go straight to an empty level.
        for round in 0..6u32 {
            let before = {
                let db = Database::builder(&folder)
                    .worker_threads_unchecked(0)
                    .open()?;
                let ks = db.keyspace("default", options)?;
                // With 30, there would have to be somebody who compacts them.
                for item in 0..20 * 50u32 {
                    let key = (round * 1_000 + item).wrapping_mul(2_654_435_761);
                    ks.insert(key.to_be_bytes(), [1; 100])?;
                    if item % 50 == 49 {
                        ks.tree.flush_active_memtable(0)?;
                    }
                }
                ks.tree.current_version().id()
            };
            let db = Database::builder(&folder).worker_threads(1).open()?;
            let ks = db.keyspace("default", options)?;
            let start = Instant::now();
            let mut idle = 0;
            while idle < 10 {
                assert!(start.elapsed() < Duration::from_secs(60));
                let is_idle =
                    !db.supervisor.compactions.needs(usize::MAX) && db.active_compactions() == 0;
                idle = if is_idle { idle + 1 } else { 0 };
                std::thread::sleep(Duration::from_millis(10));
            }
            let version = ks.tree.current_version().id();
            versions = versions.max(version - before);
            run_compaction(&ks, &db.supervisor.snapshot_tracker, &db.stats)?;
            assert_eq!(version, ks.tree.current_version().id(), "more to do");
        }
        assert!(versions > 1, "one compaction was always enough");
        Ok(())
    }

    /// The worker that does not compact passes the message on, if anybody needs it.
    #[test]
    fn message_for_another_worker() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        let db = Database::builder(&folder)
            .worker_threads_unchecked(0)
            .open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        let first = WorkerState {
            pool_size: 2,
            worker_id: 0,
            supervisor: db.supervisor.clone(),
            rx: db.worker_pool.rx.clone(),
            sender: db.worker_pool.sender.clone(),
            stats: db.stats.clone(),
        };
        ks.request_compaction(1);
        worker_tick(&first)?;
        assert_eq!(1, first.rx.len());
        assert!(db.supervisor.compactions.needs(1));

        db.supervisor.compactions.begin();
        worker_tick(&first)?;
        assert_eq!(0, first.rx.len(), "the other one is at it");
        Ok(())
    }

    /// A worker that is busy with a flush looks for compactions after that, so nobody has to
    /// pass on a message for it, over and over.
    #[test]
    fn no_message_for_a_busy_worker() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        let db = Database::builder(&folder)
            .worker_threads_unchecked(0)
            .open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        let worker = |worker_id| WorkerState {
            pool_size: 2,
            worker_id,
            supervisor: db.supervisor.clone(),
            rx: db.worker_pool.rx.clone(),
            sender: db.worker_pool.sender.clone(),
            stats: db.stats.clone(),
        };
        ks.insert("a", "a")?;
        ks.rotate_memtable()?;
        let lock = ks.tree.get_flush_lock();
        std::thread::scope(|scope| {
            let busy = scope.spawn(|| worker_tick(&worker(1)));
            while db.outstanding_flushes() > 0 {
                std::thread::yield_now();
            }
            ks.request_compaction(1);
            worker_tick(&worker(0))?;
            assert_eq!(0, db.worker_pool.rx.len());
            drop(lock);
            busy.join().expect("no panic")
        })?;
        assert!(!db.supervisor.compactions.needs(usize::MAX));
        Ok(())
    }

    /// What a keyspace asks for after the database was dropped does not keep it open.
    #[test]
    fn keyspace_that_outlives_the_database() -> crate::Result<()> {
        type Use = fn(&Keyspace) -> crate::Result<()>;
        let uses: [(bool, Use); 4] = [
            (false, |ks| {
                let mut ingestion = ks.start_ingestion()?;
                ingestion.write("b", "x")?;
                ingestion.finish()
            }),
            (false, |ks| ks.rotate_memtable().map(|_| ())),
            (false, |ks| {
                ks.request_rotation();
                ks.request_compaction(1);
                Ok(())
            }),
            // Without workers, writes do all that is to be done, and start journals.
            (true, |ks| {
                for item in 0..200u8 {
                    ks.insert([item], [1; 1_000])?;
                }
                Ok(())
            }),
        ];
        for (is_inline, use_it) in uses {
            let folder = tempfile::tempdir()?;
            let builder = Database::builder(&folder).journal_sizes_unchecked(20_000, 60_000);
            let db = if is_inline {
                builder.worker_threads_unchecked(0).inline_maintenance(true)
            } else {
                builder.worker_threads(1)
            }
            .open()?;
            let options = || KeyspaceCreateOptions::default().max_memtable_size(5_000);
            let other = db.keyspace("other", options)?;
            other.insert("a", "x")?;
            drop(other);
            let ks = db.keyspace("default", options)?;
            ks.insert("a", "x")?;
            drop(db);
            use_it(&ks)?;
            ks.insert("c", "x")?;
            let count = ks.iter().count();
            drop(ks);

            assert!(crate::journal::closed::read(folder.path())?.is_some());
            let db = Database::builder(&folder).open()?;
            assert_eq!(count, db.keyspace("default", options)?.iter().count());
            assert!(db.keyspace("other", options)?.contains_key("a")?);
        }
        Ok(())
    }

    /// Who waits for workers does not when there are none any more.
    #[test]
    fn nobody_waits_for_workers_that_are_gone() -> crate::Result<()> {
        use std::time::Duration;

        for is_poisoned in [false, true] {
            let folder = tempfile::tempdir()?;
            let db = Database::builder(&folder)
                .worker_threads_unchecked(0)
                .open()?;
            let halted = db.keyspace("halted", KeyspaceCreateOptions::default)?;
            for item in 0..30u8 {
                halted.insert([item], "x")?;
                // So that they overlap
                halted.insert([100], "x")?;
                halted.tree.flush_active_memtable(0)?;
            }
            let rotated = db.keyspace("rotated", KeyspaceCreateOptions::default)?;
            rotated.insert("a", "x")?;

            std::thread::scope(|scope| -> crate::Result<()> {
                let halted = scope.spawn(|| halted.insert("a", "x"));
                let rotated = scope.spawn(|| rotated.rotate_memtable_and_wait());
                std::thread::sleep(Duration::from_millis(50));
                assert!(!halted.is_finished() && !rotated.is_finished());
                let db = if is_poisoned {
                    db.is_poisoned.poison();
                    Some(db)
                } else {
                    drop(db);
                    None
                };
                // The write was done before the wait.
                halted.join().expect("no panic")?;
                let result = rotated.join().expect("no panic");
                assert!(matches!(result, Err(crate::Error::Poisoned)));
                drop(db);
                Ok(())
            })?;
            drop((halted, rotated));
            let db = Database::builder(&folder).open()?;
            let options = KeyspaceCreateOptions::default;
            assert_eq!(32, db.keyspace("halted", options)?.iter().count());
        }
        Ok(())
    }

    /// When the database is dropped, its journal is synced and closed, however long the
    /// workers take, and then it can be opened.
    #[test]
    fn closed_when_dropped() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        ENDS_SLOWLY.store(true, Relaxed);
        for round in 0..10u8 {
            let db = Database::builder(&folder).worker_threads(2).open()?;
            assert!(crate::journal::closed::read(folder.path())?.is_none());
            db.keyspace("default", KeyspaceCreateOptions::default)?
                .insert([round], "x")?;

            // Nobody else can have it before that, whoever still holds the journal.
            let supervisor = db.supervisor.clone();
            drop(db);
            let opened = Database::builder(&folder).open();
            assert!(matches!(opened, Err(crate::Error::Locked)));
            drop(supervisor);
            assert!(crate::journal::closed::read(folder.path())?.is_some());

            let db = Database::builder(&folder).worker_threads(2).open()?;
            drop(db);
            assert!(crate::journal::closed::read(folder.path())?.is_some());
        }
        ENDS_SLOWLY.store(false, Relaxed);
        Ok(())
    }

    /// So many tables that writers are stopped until they are compacted. With tiny
    /// memtables, there are many more messages than the queue has space for.
    #[test]
    fn writers_never_stop_for_good() -> crate::Result<()> {
        use std::{
            sync::atomic::AtomicU64,
            time::{Duration, Instant},
        };

        for (workers, keyspaces) in [(1, 4), (2, 6)] {
            let folder = tempfile::tempdir()?;
            let db = Database::builder(&folder).worker_threads(workers).open()?;
            let options = || KeyspaceCreateOptions::default().max_memtable_size(2_000);
            let keyspaces = (0..keyspaces)
                .map(|id| db.keyspace(&format!("{id}"), options))
                .collect::<crate::Result<Vec<_>>>()?;
            let running = AtomicUsize::new(0);
            let written = AtomicU64::new(0);
            let start = Instant::now();

            std::thread::scope(|scope| {
                for thread in 0..keyspaces.len() as u64 * 3 {
                    let keyspace = &keyspaces[thread as usize % keyspaces.len()];
                    running.fetch_add(1, Relaxed);
                    let (running, written) = (&running, &written);
                    scope.spawn(move || {
                        let mut key = thread;
                        while start.elapsed() < Duration::from_secs(4) {
                            key = key
                                .wrapping_mul(6_364_136_223_846_793_005)
                                .wrapping_add(1_442_695_040_888_963_407);
                            if keyspace.insert(key.to_be_bytes(), [1; 100]).is_err() {
                                break;
                            }
                            written.fetch_add(1, Relaxed);
                        }
                        running.fetch_sub(1, Relaxed);
                    });
                }
                while running.load(Relaxed) > 0 {
                    if start.elapsed() > Duration::from_secs(60) {
                        // Ends those that wait
                        db.is_poisoned.poison();
                        panic!("{running:?} writers wait forever, after {written:?} writes");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });

            // Everything is flushed and compacted, also when nobody writes any more.
            let is_idle = || {
                let is_flushed = |ks: &Keyspace| ks.tree.sealed_memtable_count() == 0;
                keyspaces.iter().all(is_flushed)
                    && !db.supervisor.compactions.needs(usize::MAX)
                    && db.active_compactions() == 0
            };
            let mut idle = 0;
            while idle < 10 {
                assert!(start.elapsed() < Duration::from_secs(60), "work is lost");
                idle = if is_idle() { idle + 1 } else { 0 };
                std::thread::sleep(Duration::from_millis(10));
            }
            for keyspace in &keyspaces {
                let version = keyspace.tree.current_version().id();
                run_compaction(keyspace, &db.supervisor.snapshot_tracker, &db.stats)?;
                assert_eq!(version, keyspace.tree.current_version().id(), "more to do");
            }
        }
        Ok(())
    }

    /// Inline maintenance does everything background workers do, on the writing
    /// thread: it flushes, compacts, and leaves a database that reopens, with
    /// or without workers.
    #[test]
    fn inline_maintenance_flushes_and_compacts() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        let options = || KeyspaceCreateOptions::default().max_memtable_size(16 * 1_024);
        let value = |i: u32| format!("{i:0>1000}");

        {
            let db = Database::builder(&folder)
                .worker_threads_unchecked(0)
                .inline_maintenance(true)
                .open()?;
            assert_eq!(0, db.active_thread_counter.load(Relaxed));

            let ks = db.keyspace("default", options)?;
            for i in 0..1_000u32 {
                ks.insert((i * 7 % 1_000).to_be_bytes(), value(i * 7 % 1_000))?;
                assert!(ks.tree.sealed_memtable_count() < 4);
                assert!(ks.tree.l0_run_count() < 20);
            }
            assert!(ks.tree.table_count() > 0);
            assert!(db.compactions_completed() > 0);
            assert!(db.worker_pool.rx.is_empty());

            // batches run it as well
            let tables = db.compactions_completed();
            for i in 1_000..1_200u32 {
                let mut batch = db.batch();
                batch.insert(&ks, i.to_be_bytes(), value(i));
                batch.commit()?;
            }
            assert!(db.compactions_completed() > tables);

            ks.insert("x", "x")?;
            ks.rotate_memtable_and_wait()?;
            assert_eq!(0, ks.tree.sealed_memtable_count());
            ks.remove("x")?;
        }

        for inline in [true, false] {
            let builder = Database::builder(&folder);
            let db = if inline {
                builder.worker_threads_unchecked(0).inline_maintenance(true)
            } else {
                builder
            }
            .open()?;
            let ks = db.keyspace("default", options)?;
            assert_eq!(1_200, ks.iter().count());
            for i in 0..1_200u32 {
                assert_eq!(
                    value(i).as_bytes(),
                    &*ks.get(i.to_be_bytes())?.expect("should exist"),
                );
            }
        }

        Ok(())
    }

    /// Work left in the queue when the database was closed is redone when it
    /// is opened again.
    #[test]
    fn inline_maintenance_runs_recovered_work() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;

        {
            let db = Database::builder(&folder)
                .worker_threads_unchecked(0)
                .open()?;
            let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
            ks.insert("a", "a")?;
            assert!(ks.rotate_memtable()?);
            assert_eq!(1, ks.tree.sealed_memtable_count());
        }

        let db = Database::builder(&folder)
            .worker_threads_unchecked(0)
            .inline_maintenance(true)
            .open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        assert!(db.worker_pool.rx.is_empty());
        assert_eq!(0, ks.tree.sealed_memtable_count());
        assert_eq!(b"a", &*ks.get("a")?.expect("should exist"));

        Ok(())
    }

    /// A failure in inline maintenance poisons the database, as a crashed
    /// worker does: the write that triggered it is already in the journal, but
    /// no later write is accepted.
    #[cfg(unix)]
    #[test]
    fn inline_maintenance_failure_poisons_database() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        let db = Database::builder(&folder)
            .worker_threads_unchecked(0)
            .inline_maintenance(true)
            .open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        ks.insert("a", "a")?;

        // A flush writes a table file; make that impossible.
        let tables = ks.path().join("tables");
        std::fs::remove_dir_all(&tables)?;
        std::fs::write(&tables, "not a directory")?;
        assert!(ks.rotate_memtable()?);
        assert!(ks.run_inline_maintenance().is_err());

        ks.rotate_memtable()?;
        ks.insert("b", "b")?;
        assert!(ks.rotate_memtable()?);
        ks.insert("c", "c")?;
        assert!(matches!(ks.insert("d", "d"), Err(crate::Error::Poisoned)));
        assert_eq!(b"a", &*ks.get("a")?.expect("should exist"));

        Ok(())
    }

    /// The same failure while the database is opened must not keep it from
    /// opening: what is in it can still be read, as with workers, whose
    /// failures do not fail `open` either. Without this, a store that is out
    /// of space, or has one damaged table, could never be opened again.
    #[cfg(unix)]
    #[test]
    fn inline_maintenance_failure_in_recovery_poisons_database() -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        // Tables that are due for a compaction, which recovery queues. The
        // compaction is left undone: there are no workers.
        let keyspace = {
            let db = Database::builder(&folder)
                .worker_threads_unchecked(0)
                .open()?;
            let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
            for key in ["a", "b", "c", "d", "e", "f"] {
                ks.insert(key, key)?;
                assert!(ks.rotate_memtable()?);
                let lock = ks.tree.get_flush_lock();
                lsm_tree::AbstractTree::flush(&ks.tree, &lock, 0)?;
            }
            ks.path().to_path_buf()
        };
        // A flush ends with a new version file; make that impossible.
        let latest = std::fs::read_dir(&keyspace)?
            .filter_map(|entry| {
                entry
                    .ok()?
                    .file_name()
                    .to_str()?
                    .strip_prefix('v')?
                    .parse()
                    .ok()
            })
            .max()
            .unwrap_or(0_u64);
        let blocked: Vec<_> = (1..4)
            .map(|n| keyspace.join(format!("v{}", latest + n)))
            .collect();
        for path in &blocked {
            std::fs::create_dir(path)?;
        }

        let open = || {
            Database::builder(&folder)
                .worker_threads_unchecked(0)
                .inline_maintenance(true)
                .open()
        };
        {
            let db = open()?;
            let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
            assert_eq!(b"a", &*ks.get("a")?.expect("should exist"));
            assert!(db.is_poisoned.is_poisoned());
        }

        // Once the reason is gone, the next start does the work.
        for path in &blocked {
            std::fs::remove_dir(path)?;
        }
        let db = open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        assert!(!db.is_poisoned.is_poisoned());
        assert_eq!(0, ks.tree.sealed_memtable_count());
        assert_eq!(b"a", &*ks.get("a")?.expect("should exist"));
        ks.insert("b", "b")?;
        Ok(())
    }

    /// Every worker that is actually spawned holds exactly one slot.
    #[test]
    fn claim_and_spawn_claims_one_slot_per_worker() {
        let counter = Arc::new(AtomicUsize::new(0));

        let handles = claim_and_spawn(3, &counter, |i| Ok::<_, std::io::Error>(i))
            .expect("all spawns succeed");

        assert_eq!(handles, vec![0, 1, 2]);
        assert_eq!(counter.load(Relaxed), 3);
    }

    /// A failed spawn releases its own slot and never claims one for the workers
    /// it did not get to. `DatabaseInner::drop` spins until the counter reaches
    /// zero, so a slot held by a thread that does not exist hangs the close
    /// forever.
    #[test]
    fn claim_and_spawn_counts_live_workers_only() {
        let counter = Arc::new(AtomicUsize::new(0));

        let result = claim_and_spawn(4, &counter, |i| {
            if i == 2 {
                Err(std::io::Error::other("cannot spawn thread"))
            } else {
                Ok(i)
            }
        });

        assert!(result.is_err());
        assert_eq!(
            counter.load(Relaxed),
            2,
            "only the two workers that started should hold a slot",
        );
    }

    /// A worker leaving normally releases its slot in the counter.
    #[test]
    fn active_thread_guard_decrements_on_scope_exit() {
        let counter = Arc::new(AtomicUsize::new(1));
        {
            let _guard = ActiveThreadGuard(counter.clone());
            assert_eq!(counter.load(Relaxed), 1);
        }
        assert_eq!(counter.load(Relaxed), 0);
    }

    /// A worker that returns an error releases its slot too: `Database::drop`
    /// spins until the counter reaches zero, so a leaked slot would hang the
    /// close forever.
    #[test]
    fn active_thread_guard_decrements_on_early_return() {
        let counter = Arc::new(AtomicUsize::new(1));

        fn failing_worker(counter: Arc<AtomicUsize>) -> Result<(), ()> {
            let _guard = ActiveThreadGuard(counter);
            Err(())
        }

        assert!(failing_worker(counter.clone()).is_err());
        assert_eq!(counter.load(Relaxed), 0);
    }

    /// A panicking worker releases its slot as well.
    #[test]
    fn active_thread_guard_decrements_on_panic() {
        let counter = Arc::new(AtomicUsize::new(1));
        let counter_in_thread = counter.clone();

        let outcome = std::thread::spawn(move || {
            let _guard = ActiveThreadGuard(counter_in_thread);
            panic!("worker crashed");
        })
        .join();

        assert!(outcome.is_err());
        assert_eq!(counter.load(Relaxed), 0);
    }
}
