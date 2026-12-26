use assert_matches::assert_matches;

use super::*;
use crate::testutil::tempdir;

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
    assert_eq!(
        parse(SecretKeyMessage { alg: 2, ..valid }),
        Err(KeyErr::Alg(AlgErr::Unsupported(2)))
    );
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
