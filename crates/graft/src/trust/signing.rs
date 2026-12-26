//! How a client signs: whether it starts signed logs, and what is in the
//! genesis record of a log that it starts.

use std::{path::PathBuf, str::FromStr};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::{
    alg::SigAlg,
    key::{KeyRecord, PublicKeyRecord, ROLE_ROOT, ROLE_WRITER, Roles},
    payload::{GENESIS_VERSION, Genesis, TrustPolicy},
    signer::CommitSigner,
};
use crate::core::{LogId, lsn::LSN};

/// Whether this client makes logs signed ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningMode {
    #[default]
    Off,
    /// Needs a signer.
    Sign,
}

/// The settings of a client that signs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SigningConfig {
    pub mode: SigningMode,

    /// Whether a log that has unsigned commits may be made a signed one. It
    /// cannot be undone, and clients that do not know signed logs cannot use
    /// the log any more.
    pub upgrade_existing: bool,

    /// The policy of new signed logs, see [`TrustPolicy`].
    pub allowed_algs: Vec<u32>,
    pub min_roots: u32,

    /// Further keys of new signed logs, such as a recovery key. The key of
    /// this client is always one of them, with both roles.
    pub initial_keys: Vec<InitialKey>,

    /// The secret key file of a software signer.
    pub key_file: Option<PathBuf>,
}

impl Default for SigningConfig {
    fn default() -> Self {
        Self {
            mode: SigningMode::Off,
            upgrade_existing: false,
            allowed_algs: SigAlg::IMPLEMENTED.map(u32::from).into(),
            min_roots: 1,
            initial_keys: Vec::new(),
            key_file: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct InitialKey {
    /// `gk1:` and so on.
    #[serde(with = "as_text")]
    pub key: PublicKeyRecord,
    /// `root`, `writer` or `root,writer`.
    #[serde(with = "as_text")]
    pub roles: Roles,
}

/// (De)serializes a value in its text form.
mod as_text {
    use std::fmt::Display;

    use super::FromStr;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<T: Display, S: Serializer>(value: &T, to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(value)
    }

    pub fn deserialize<'de, T, D>(from: D) -> Result<T, D::Error>
    where
        T: FromStr<Err: Display>,
        D: Deserializer<'de>,
    {
        String::deserialize(from)?.parse().map_err(D::Error::custom)
    }
}

impl SigningConfig {
    /// The genesis record that makes `log` a signed one at `lsn`.
    pub(crate) fn genesis(
        &self,
        signer: PublicKeyRecord,
        log: &LogId,
        lsn: LSN,
        prior_digest: [u8; 32],
    ) -> Genesis {
        let own = signer.with_roles(ROLE_ROOT | ROLE_WRITER);
        let others = self.initial_keys.iter().cloned();
        let others = others.map(|initial| initial.key.with_roles(initial.roles.bits()));
        let keys: Vec<KeyRecord> = std::iter::once(own).chain(others).collect();
        Genesis {
            version: GENESIS_VERSION,
            log: log.copy_to_bytes(),
            genesis_lsn: lsn.to_u64(),
            prior_digest: Bytes::copy_from_slice(&prior_digest),
            policy: TrustPolicy {
                allowed_algs: self.allowed_algs.clone(),
                min_roots: self.min_roots,
            },
            keys,
            nonce: Bytes::copy_from_slice(&rand::random::<[u8; 16]>()),
        }
    }

    /// Checks at startup what would otherwise fail when a log is created.
    pub(crate) fn validate(
        &self,
        signer: Option<&dyn CommitSigner>,
        require_signed: bool,
    ) -> Result<(), String> {
        if self.upgrade_existing && require_signed {
            return Err(
                "signing.upgrade_existing cannot be used together with require_signed: a client \
                 that uses signed logs only cannot read the log it would upgrade"
                    .into(),
            );
        }
        let signer = signer.map(CommitSigner::public_key);
        if let Some(signer) = &signer {
            signer
                .validate()
                .map_err(|err| format!("the signer has an unusable key: {err}"))?;
        }
        if self.mode == SigningMode::Off {
            return Ok(());
        }
        if cfg!(not(feature = "unstable-trust-commits")) {
            return Err(
                "this build of Graft cannot create signed logs (signing.mode = \"sign\")".into(),
            );
        }
        let signer = signer.ok_or("signing.mode = \"sign\" needs a signer or signing.key_file")?;
        let log = LogId::random();
        self.genesis(signer, &log, LSN::FIRST, [0; 32])
            .validate(&log, LSN::FIRST)
            .map_err(|reason| format!("the signing settings make no valid log: {reason}"))
    }
}
