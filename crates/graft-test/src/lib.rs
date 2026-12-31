pub mod workload;

use std::{
    ffi::CString,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex, MutexGuard, Once},
};

use graft::core::LogId;
use graft::{
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig},
    rt::runtime::{Runtime, RuntimeBuilder},
};
use graft_sqlite::vfs::GraftVfs;
use graft_tracing::{SubscriberInitExt, TracingConsumer, setup_tracing_with_writer};
#[cfg(not(target_family = "wasm"))]
use precept::dispatch::test::TestDispatch;
use rusqlite::{Connection, ToSql};
use sqlite_plugin::vfs::{RegisterOpts, register_static};
use tracing_subscriber::fmt::TestWriter;

/// Serialises tests that arm precept faults.
///
/// Faults are process-global, so a fault armed by one test can fire in another
/// test running on a different thread of the same test binary. Tests that arm
/// a fault, and tests sharing a binary with one, hold this guard for their
/// whole body.
///
/// Every fault is disarmed when the lock is taken and again when the guard
/// drops, so a fault armed by a test that failed before it fired cannot trip
/// in the next test.
pub fn fault_lock() -> FaultLockGuard {
    static FAULT_LOCK: Mutex<()> = Mutex::new(());
    let guard = FAULT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    disarm_all_faults();
    FaultLockGuard { _guard: guard }
}

/// Held for the body of a test that arms faults. See [`fault_lock`].
pub struct FaultLockGuard {
    _guard: MutexGuard<'static, ()>,
}

impl Drop for FaultLockGuard {
    fn drop(&mut self) {
        // Runs before the mutex is released, including while unwinding.
        disarm_all_faults();
    }
}

/// Clears pending trips and disables random tripping for every fault. There
/// are none on wasm.
fn disarm_all_faults() {
    #[cfg(not(target_family = "wasm"))]
    for fault in precept::fault::FAULT_CATALOG {
        fault.set_pending(0);
        fault.disable();
    }
}

/// This function should be run at the start of all integration tests in ./tests/*.
/// Faults may be re-enabled via precept APIs if needed.
pub fn ensure_test_env() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        setup_tracing_with_writer(TracingConsumer::Test, TestWriter::default(), None).init();
        #[cfg(not(target_family = "wasm"))]
        precept::init(&TestDispatch).expect("failed to setup precept");
        precept::fault::disable_all();
        #[cfg(not(target_family = "wasm"))]
        graft::fault::set_crash_mode(graft::fault::CrashMode::Panic);
    });
}

/// A thread that drives a Tokio runtime continuously, with a paused clock that
/// advances whenever it is idle.
#[cfg(not(target_family = "wasm"))]
struct Driver {
    thread: std::thread::JoinHandle<()>,
    shutdown_tx: Arc<tokio::sync::Notify>,
}

#[cfg(not(target_family = "wasm"))]
impl Driver {
    fn start() -> (Self, tokio::runtime::Handle) {
        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .start_paused(true)
            .enable_all()
            .build()
            .unwrap();
        let handle = tokio_rt.handle().clone();
        let shutdown_tx = Arc::new(tokio::sync::Notify::const_new());
        let shutdown_rx = shutdown_tx.clone();
        let thread = std::thread::Builder::new()
            .name("graft-runtime".to_string())
            .spawn(move || tokio_rt.block_on(async { shutdown_rx.notified().await }))
            .expect("failed to spawn backend thread");
        (Self { thread, shutdown_tx }, handle)
    }

    fn stop(self) -> std::thread::Result<()> {
        self.shutdown_tx.notify_one();
        self.thread.join()
    }
}

pub struct GraftTestRuntime {
    #[cfg(not(target_family = "wasm"))]
    driver: Driver,
    runtime: Runtime,
    remote: Arc<Remote>,

    // this is set the first time a vfs is created for this test runtime
    vfs_id: Option<CString>,
}

impl Deref for GraftTestRuntime {
    type Target = Runtime;

    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}

impl DerefMut for GraftTestRuntime {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.runtime
    }
}

impl GraftTestRuntime {
    pub fn with_memory_remote() -> GraftTestRuntime {
        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        Self::with_remote(remote)
    }

    pub fn with_remote(remote: Arc<Remote>) -> GraftTestRuntime {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        Self::configured(remote, storage, |builder| {
            use graft::trust::{alg::SigAlg, fixtures::software_key, key_file::SecretKeyFile};
            let key = SecretKeyFile::new(software_key(SigAlg::DEFAULT, 17), "test".into()).unwrap();
            builder.signer(Arc::new(key))
        })
    }

    /// Fixtures for the old per-page commit and unsigned crash records.
    pub fn legacy_memory() -> Self {
        Self::legacy_remote(Arc::new(RemoteConfig::Memory.build().unwrap()))
    }
    pub fn legacy_remote(remote: Arc<Remote>) -> Self {
        Self::with_storage(
            remote,
            Arc::new(FjallStorage::open_temporary().unwrap()),
            false,
        )
    }
    pub fn legacy_peer(&self) -> Self {
        Self::legacy_remote(self.remote.clone())
    }

    pub fn with_storage(
        remote: Arc<Remote>,
        storage: Arc<FjallStorage>,
        require_signed: bool,
    ) -> GraftTestRuntime {
        Self::configured(remote, storage, |builder| {
            builder
                .with_legacy_fixtures()
                .require_signed(require_signed)
        })
    }

    #[cfg(not(target_family = "wasm"))]
    pub fn configured(
        remote: Arc<Remote>,
        storage: Arc<FjallStorage>,
        configure: impl FnOnce(RuntimeBuilder) -> RuntimeBuilder,
    ) -> GraftTestRuntime {
        let (driver, handle) = Driver::start();
        let builder = RuntimeBuilder::new(remote.clone(), storage).driven_handle(handle);
        let runtime = configure(builder).build().unwrap();
        GraftTestRuntime { driver, runtime, remote, vfs_id: None }
    }

    /// On wasm the calling thread drives the runtime.
    #[cfg(target_family = "wasm")]
    pub fn configured(
        remote: Arc<Remote>,
        storage: Arc<FjallStorage>,
        configure: impl FnOnce(RuntimeBuilder) -> RuntimeBuilder,
    ) -> GraftTestRuntime {
        let builder = RuntimeBuilder::new(remote.clone(), storage);
        let runtime = configure(builder).build().unwrap();
        GraftTestRuntime { runtime, remote, vfs_id: None }
    }

    /// Spawn a new runtime connected to the same remote as this runtime
    pub fn spawn_peer(&self) -> GraftTestRuntime {
        Self::with_remote(self.remote.clone())
    }

    pub fn open_sqlite(&mut self, dbname: &str, remote: Option<LogId>) -> GraftSqliteConn {
        let vfs_id = self.ensure_vfs();
        let conn = Connection::open(format!("file:{dbname}?vfs={vfs_id}")).unwrap();
        let conn = GraftSqliteConn { conn };
        if let Some(remote) = remote {
            conn.graft_pragma_arg("clone", remote.serialize()).unwrap();
        }
        conn
    }

    /// Test-only: expose the remote storage for corruption tests.
    pub fn remote(&self) -> &Remote {
        &self.remote
    }

    pub fn shutdown(self) -> std::thread::Result<()> {
        #[cfg(not(target_family = "wasm"))]
        self.driver.stop()?;
        Ok(())
    }

    /// Ensures the VFS is registered and returns its name.
    pub fn ensure_vfs(&mut self) -> &str {
        let vfs_id = self.vfs_id.get_or_insert_with(|| {
            // generate a 16 byte random ascii CString
            let vfs_id = {
                let mut bytes = [0u8; 16];
                for byte in bytes.iter_mut() {
                    *byte = rand::random::<u8>() % 26 + b'a';
                }
                CString::new(bytes.to_vec()).unwrap()
            };
            register_static(
                vfs_id.clone(),
                GraftVfs::new(self.runtime.clone()),
                RegisterOpts { make_default: false },
            )
            .expect("failed to register vfs");
            vfs_id
        });
        vfs_id.to_str().unwrap()
    }
}

pub struct GraftSqliteConn {
    conn: rusqlite::Connection,
}

impl Deref for GraftSqliteConn {
    type Target = rusqlite::Connection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

impl DerefMut for GraftSqliteConn {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.conn
    }
}

impl From<GraftSqliteConn> for rusqlite::Connection {
    fn from(conn: GraftSqliteConn) -> rusqlite::Connection {
        conn.conn
    }
}

impl GraftSqliteConn {
    pub fn graft_pragma(&self, suffix: &str) -> rusqlite::Result<()> {
        let pragma = format!("graft_{suffix}");
        self.pragma_query(None, &pragma, |row| {
            let output: String = row.get(0).unwrap();
            tracing::debug!("{pragma} output: {output}");
            Ok(())
        })
    }

    pub fn graft_pragma_arg<T: ToSql>(&self, suffix: &str, arg: T) -> rusqlite::Result<()> {
        let pragma = format!("graft_{suffix}");
        self.pragma(None, &pragma, arg, |row| {
            let output: String = row.get(0).unwrap();
            tracing::debug!("{pragma} output: {output}");
            Ok(())
        })
    }
}
