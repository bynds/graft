//! `graft-tool key`: software keys that sign commits.

use std::path::PathBuf;

use clap::Subcommand;
use graft::trust::{
    alg::SigAlg,
    key::PublicKeyRecord,
    key_file::{KeyFileErr, SecretKeyFile},
};

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Generate a key and write it, unencrypted, to a new file
    Generate {
        /// pair-mldsa65-p384, pair-mldsa65-p256 or pair-mldsa65-ed25519
        #[arg(long, default_value_t = SigAlg::DEFAULT)]
        alg: SigAlg,

        /// Stored with the key and shown to others, at most 64 bytes
        #[arg(long)]
        label: String,

        /// The secret key file to create. It must not exist
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the public key in a secret key file
    Show { file: PathBuf },
}

pub fn run(command: KeyCommand) -> Result<(), KeyFileErr> {
    match command {
        KeyCommand::Generate { alg, label, out } => {
            let file = SecretKeyFile::generate(alg, label)?;
            file.create(&out)?;
            if cfg!(not(unix)) {
                eprintln!(
                    "warning: access to {} is not restricted: it has the permissions of its \
                     directory, and the key in it is not encrypted",
                    out.display()
                );
            }
            print_public_key(&file.public_key())?;
        }
        KeyCommand::Show { file } => {
            let record = SecretKeyFile::load(&file)?.public_key();
            print_public_key(&record)?;
        }
    }
    Ok(())
}

fn print_public_key(record: &PublicKeyRecord) -> Result<(), KeyFileErr> {
    let key_id = record.key_id().map_err(graft::trust::key::KeyErr::from)?;
    println!("public key:  {record}");
    println!("key id:      {key_id}");
    println!("fingerprint: {}", key_id.fingerprint());
    Ok(())
}
