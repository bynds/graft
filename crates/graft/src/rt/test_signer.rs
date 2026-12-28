//! A signer for tests that decide when and whether it signs.

use std::{
    fmt,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

use bytes::Bytes;
use futures::future::BoxFuture;
use parking_lot::Mutex;

use crate::trust::{
    alg::{SigAlg, SoftwareKey},
    fixtures::software_key,
    key::PublicKeyRecord,
    signer::{CommitSigner, SignErr},
};

type Hook = Box<dyn FnMut() -> Result<(), SignErr> + Send>;

/// Signs with a software key. `hook` runs first and can fail instead.
pub struct Signer {
    pub key: SoftwareKey,
    pub hook: Mutex<Option<Hook>>,
    /// How often it was asked to sign.
    pub asked: AtomicUsize,
}

impl Signer {
    /// The key is always the same for the same `seed`.
    pub fn new(seed: u8) -> Self {
        Self::with_alg(SigAlg::DEFAULT, seed)
    }

    pub fn with_alg(alg: SigAlg, seed: u8) -> Self {
        Self {
            key: software_key(alg, seed),
            hook: Mutex::default(),
            asked: AtomicUsize::new(0),
        }
    }

    #[cfg(feature = "trust-changes")]
    pub fn before_signing(&self, hook: impl FnMut() -> Result<(), SignErr> + Send + 'static) {
        *self.hook.lock() = Some(Box::new(hook));
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer")
    }
}

impl CommitSigner for Signer {
    fn public_key(&self) -> PublicKeyRecord {
        public_key(&self.key)
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Bytes, SignErr>> {
        self.asked.fetch_add(1, SeqCst);
        let allowed = self.hook.lock().as_mut().map_or(Ok(()), |hook| hook());
        let signature = allowed.map(|()| self.key.sign(message).unwrap());
        Box::pin(std::future::ready(signature))
    }
}

pub fn public_key(key: &SoftwareKey) -> PublicKeyRecord {
    PublicKeyRecord {
        alg: key.alg().into(),
        public_key: key.public_key().clone(),
        label: "test".into(),
    }
}
