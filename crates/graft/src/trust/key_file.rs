//! The secret key file of the software signer.
//!
//! The file is plaintext: `gs1:` followed by the base58 of the encoded secrets
//! and a newline. It is meant for servers, tests, and a recovery key that its
//! owner keeps somewhere safe.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use bilrost::Message;
use bytes::Bytes;
use futures::future::{self, BoxFuture};
use thiserror::Error;

use super::{
    alg::{SigAlg, SoftwareKey},
    key::{self, KeyErr, PublicKeyRecord},
    signer::{CommitSigner, SignErr},
};

const SECRET_KEY_PREFIX: &str = "gs1:";

#[derive(Debug, Error)]
pub enum KeyFileErr {
    #[error(transparent)]
    Key(#[from] KeyErr),

    #[error("key file: {0}")]
    Io(#[from] io::Error),

    #[error(
        "the key file can be accessed by its group or by others (mode {mode:04o}); \
         restrict it to its owner, for example with `chmod 600`"
    )]
    InsecureMode { mode: u32 },
}

/// No `Debug`, because it would show the secrets.
#[derive(Clone, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
struct SecretKeyMessage {
    #[bilrost(1)]
    alg: u32,

    /// The FIPS 204 key generation seed.
    #[bilrost(2)]
    ml_dsa_seed: Bytes,

    /// The scalar of P-256 or P-384 (big-endian, 32 or 48 bytes) or an
    /// Ed25519 seed.
    #[bilrost(3)]
    classical: Bytes,

    #[bilrost(4)]
    label: String,
}

/// A software key and its label, as a secret key file holds them.
#[derive(Debug)]
pub struct SecretKeyFile {
    key: SoftwareKey,
    label: String,
}

impl SecretKeyFile {
    pub fn new(key: SoftwareKey, label: String) -> Result<Self, KeyErr> {
        let file = Self { key, label };
        file.public_key().validate()?;
        Ok(file)
    }

    /// Generates a key. Nothing is written.
    pub fn generate(alg: SigAlg, label: String) -> Result<Self, KeyErr> {
        Self::new(SoftwareKey::generate(alg)?, label)
    }

    pub fn key(&self) -> &SoftwareKey {
        &self.key
    }

    /// The public key and the label.
    pub fn public_key(&self) -> PublicKeyRecord {
        PublicKeyRecord {
            alg: self.key.alg().into(),
            public_key: self.key.public_key().clone(),
            label: self.label.clone(),
        }
    }

    /// Writes the key to a new file. Fails if `path` exists.
    ///
    /// On Unix only the owner can access the file. On other systems it gets
    /// the access rights that new files have in its directory.
    pub fn create(&self, path: &Path) -> Result<(), KeyFileErr> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        let written = writeln!(file, "{}", self.to_text())
            .and_then(|()| file.sync_all())
            .and_then(|()| sync_name(path));
        if let Err(err) = written {
            // This call created the file, and it holds part of a key at most.
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err.into());
        }
        Ok(())
    }

    /// Reads a key file. On Unix it is refused if its mode gives its group or
    /// others any access.
    pub fn load(path: &Path) -> Result<Self, KeyFileErr> {
        let file = File::open(path)?;
        check_mode(&file)?;
        let mut text = String::new();
        let limit = SECRET_KEY_PREFIX.len() + key::MAX_BASE58_LEN;
        (&file).take(limit as u64).read_to_string(&mut text)?;
        // Whoever created it may have been killed before its name was durable, and what
        // is done with the key would outlive it.
        #[cfg(unix)]
        file.sync_all()
            .and_then(|()| sync_name(path))
            .or_else(ignore_unsyncable)?;
        Ok(Self::from_text(text.trim_end())?)
    }

    /// Export the plaintext secret for provisioning. Never log this value.
    pub fn to_text(&self) -> String {
        let message = SecretKeyMessage {
            alg: self.key.alg().into(),
            ml_dsa_seed: Bytes::copy_from_slice(self.key.ml_dsa_seed()),
            classical: Bytes::copy_from_slice(self.key.classical_secret()),
            label: self.label.clone(),
        };
        key::encode_text(SECRET_KEY_PREFIX, &message)
    }

    /// Decode a software key supplied in memory. The caller controls its storage.
    pub fn from_text(text: &str) -> Result<Self, KeyErr> {
        let message: SecretKeyMessage = key::decode_text(SECRET_KEY_PREFIX, text)?;
        let alg = SigAlg::try_from(message.alg)?;
        let key = SoftwareKey::from_secret_bytes(alg, &message.ml_dsa_seed, &message.classical)?;
        Self::new(key, message.label)
    }
}

/// Signs at once, in the caller's thread.
impl CommitSigner for SecretKeyFile {
    fn public_key(&self) -> PublicKeyRecord {
        self.public_key()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Bytes, SignErr>> {
        let signature = self.key.sign(message);
        Box::pin(future::ready(
            signature.map_err(|err| SignErr::Failed(err.to_string())),
        ))
    }
}

/// Ignores that something cannot be synced at all: it has no disk, its file system does
/// not support it, or its directory is somebody else's.
///
/// A failure to write it is an error. So is `EROFS`: a sync on a file system that is
/// mounted read-only succeeds, but one that became read-only after an error reports it.
#[cfg(unix)]
fn ignore_unsyncable(err: io::Error) -> io::Result<()> {
    use io::ErrorKind::{InvalidInput, PermissionDenied, Unsupported};
    // `sync_all` is `F_FULLFSYNC` there, which a volume on a network, or one that is not
    // Apple's, may not know. The standard library has no kind for these two.
    #[cfg(target_vendor = "apple")]
    let is_unknown = {
        const ENOTTY: i32 = 25;
        const ENOTSUP: i32 = 45;
        matches!(err.raw_os_error(), Some(ENOTTY | ENOTSUP))
    };
    #[cfg(not(target_vendor = "apple"))]
    let is_unknown = false;
    match err.kind() {
        InvalidInput | PermissionDenied | Unsupported => {}
        _ if is_unknown => {}
        _ => return Err(err),
    }
    tracing::debug!(%err, "cannot sync a key file");
    Ok(())
}

/// Makes the name of a new file durable. Without this a power loss could take
/// the only copy of a key that a log was already created with.
fn sync_name(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
        crate::sync_dir(dir.unwrap_or(Path::new(".")))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Checks the open file, so that it cannot be replaced after the check.
#[cfg(unix)]
fn check_mode(file: &File) -> Result<(), KeyFileErr> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file.metadata()?.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(KeyFileErr::InsecureMode { mode });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_mode(_file: &File) -> Result<(), KeyFileErr> {
    Ok(())
}

#[cfg(test)]
mod tests;
