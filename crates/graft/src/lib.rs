pub mod local {
    pub mod fjall_storage;
}

pub mod rt {
    pub mod notify;
    pub mod runtime;

    mod action;
    pub(crate) mod blocking;
    mod ctx;
    mod task;
    mod task_set;
    #[cfg(all(test, feature = "signer-software", not(target_family = "wasm")))]
    mod test_signer;
    // Uses the native S3 service.
    #[cfg(all(test, not(target_family = "wasm")))]
    mod test_store;
    #[cfg(feature = "trust-changes")]
    mod trust_commit;
}

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
pub mod cleaner;
pub mod core;
pub mod err;
pub mod oracle;
pub mod remote;
pub mod setup;
pub mod snapshot;
pub mod trust;
pub mod volume;
pub mod volume_reader;
pub mod volume_writer;

#[cfg(any(test, feature = "testutil"))]
pub mod testutil;

#[cfg(feature = "precept")]
pub mod fault;

pub use err::{GraftErr, LogicalErr};

// re-export static_assertions for macros
#[doc(hidden)]
pub use static_assertions;
