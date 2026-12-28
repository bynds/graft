use assert_matches::assert_matches;

use super::*;
use crate::{
    testutil::tempdir,
    trust::{
        alg::{AlgErr, Component},
        testdata,
    },
};

fn generate(alg: SigAlg) -> SecretKeyFile {
    SecretKeyFile::generate(alg, "server".into()).unwrap()
}

#[test]
fn key_text_roundtrip() {
    for alg in SigAlg::IMPLEMENTED {
        let file = generate(alg);
        let read = SecretKeyFile::from_text(&file.to_text()).unwrap();
        assert_eq!(read.public_key(), file.public_key());
        let public_key = file.public_key();
        assert_eq!(public_key.label, "server");
        assert_eq!(public_key.to_string().parse(), Ok(public_key));
    }
    assert_matches!(
        SecretKeyFile::generate(SigAlg::DEFAULT, "x".repeat(65)),
        Err(KeyErr::LabelTooLong(65))
    );
}

#[test]
fn key_text_rejected() {
    let valid = SecretKeyMessage {
        alg: 16,
        ml_dsa_seed: vec![1; 32].into(),
        classical: vec![1; 32].into(),
        label: String::new(),
    };
    let parse = |message: SecretKeyMessage| {
        SecretKeyFile::from_text(&key::encode_text(SECRET_KEY_PREFIX, &message)).map(|_| ())
    };
    assert_eq!(parse(valid.clone()), Ok(()));
    let invalid = |component| Err(KeyErr::Alg(AlgErr::InvalidSecretKey(component)));
    for len in [0, 31, 33] {
        assert_eq!(
            parse(SecretKeyMessage {
                ml_dsa_seed: vec![1; len].into(),
                ..valid.clone()
            }),
            invalid(Component::MlDsa65)
        );
        assert_eq!(
            parse(SecretKeyMessage {
                classical: vec![1; len].into(),
                ..valid.clone()
            }),
            invalid(Component::P256)
        );
    }
    assert_eq!(
        parse(SecretKeyMessage {
            classical: vec![0; 32].into(),
            ..valid.clone()
        }),
        invalid(Component::P256)
    );
    // The secret of a P-384 key is longer than the others.
    for (len, expected) in [
        (0, invalid(Component::P384)),
        (32, invalid(Component::P384)),
        (47, invalid(Component::P384)),
        (48, Ok(())),
        (49, invalid(Component::P384)),
    ] {
        assert_eq!(
            parse(SecretKeyMessage {
                alg: 20,
                classical: vec![1; len].into(),
                ..valid.clone()
            }),
            expected
        );
    }
    assert_eq!(
        parse(SecretKeyMessage {
            classical: vec![1; 48].into(),
            ..valid.clone()
        }),
        invalid(Component::P256)
    );
    assert_eq!(
        parse(SecretKeyMessage { alg: 2, ..valid }),
        Err(KeyErr::Alg(AlgErr::Unsupported(2)))
    );
}

/// Key files of each algorithm, made of the secret keys of published test
/// vectors: see `alg::tests::software::keys_from_secrets`. Those of algorithms
/// 16 and 17 were written before components had secrets of different lengths.
#[test]
fn key_files_of_every_algorithm_load() {
    let dir = tempdir().unwrap();
    for (alg, text, pair) in [
        (
            SigAlg::PairMlDsa65P256,
            include_str!("../testdata/key-file-16.txt"),
            testdata::PAIR_16,
        ),
        (
            SigAlg::PairMlDsa65Ed25519,
            include_str!("../testdata/key-file-17.txt"),
            testdata::PAIR_17,
        ),
        (
            SigAlg::PairMlDsa65P384,
            include_str!("../testdata/key-file-20.txt"),
            testdata::PAIR_20,
        ),
    ] {
        let read = SecretKeyFile::from_text(text.trim_end()).unwrap();
        assert_eq!(read.key().alg(), alg);
        assert_eq!(read.label, "before");
        assert_eq!(
            read.key().public_key()[..],
            testdata::bytes(pair, "public_key")
        );

        // It is written as it was.
        let path = dir.path().join(alg.name());
        read.create(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        let loaded = SecretKeyFile::load(&path).unwrap();
        assert_eq!(loaded.public_key(), read.public_key());
    }
}

#[test]
fn key_file_creation() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("key");
    let file = generate(SigAlg::DEFAULT);
    file.create(&path).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    assert!(written.starts_with("gs1:") && written.ends_with('\n'));

    let loaded = SecretKeyFile::load(&path).unwrap();
    assert_eq!(loaded.public_key(), file.public_key());

    // It never overwrites a file.
    let other = generate(SigAlg::DEFAULT);
    assert_matches!(
        other.create(&path),
        Err(KeyFileErr::Io(err)) if err.kind() == io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), written);

    assert_matches!(
        SecretKeyFile::load(&dir.path().join("missing")),
        Err(KeyFileErr::Io(_))
    );
}

#[cfg(unix)]
#[test]
fn key_file_mode() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let path = dir.path().join("key");
    generate(SigAlg::DEFAULT).create(&path).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);

    for (mode, accepted) in [
        (0o400, true),
        (0o600, true),
        (0o640, false),
        (0o620, false),
        (0o604, false),
        (0o601, false),
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let result = SecretKeyFile::load(&path);
        if accepted {
            assert!(result.is_ok(), "mode {mode:o}");
        } else {
            assert_matches!(result, Err(KeyFileErr::InsecureMode { mode: found }) if found == mode);
        }
    }

    // A link that points nowhere is not followed to create a file.
    let link = dir.path().join("link");
    symlink(dir.path().join("target"), &link).unwrap();
    assert!(generate(SigAlg::DEFAULT).create(&link).is_err());
    assert!(!dir.path().join("target").exists());
}

/// A key file that could not be written to the disk is an error, and one that cannot be
/// synced at all is not.
#[cfg(unix)]
#[test]
fn a_key_file_that_cannot_be_synced() {
    use std::io::{Error, ErrorKind};

    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::InvalidInput,
        ErrorKind::Unsupported,
    ] {
        ignore_unsyncable(Error::from(kind)).unwrap();
    }
    const EIO: i32 = 5;
    // Of a file system that stopped to take writes after an error
    const EROFS: i32 = 30;
    for failure in [EIO, EROFS] {
        let failed = ignore_unsyncable(Error::from_raw_os_error(failure)).unwrap_err();
        assert_eq!(failed.raw_os_error(), Some(failure));
    }
    #[cfg(target_vendor = "apple")]
    for unknown in [25, 45, 102] {
        ignore_unsyncable(Error::from_raw_os_error(unknown)).unwrap();
    }
    ignore_unsyncable(Error::from(ErrorKind::StorageFull)).unwrap_err();
}
