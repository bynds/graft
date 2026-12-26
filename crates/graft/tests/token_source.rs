#![cfg(feature = "testutil")]

use graft::remote::credentials::{EnvTokenSource, FileTokenSource, IdentityTokenSource};

/// The file is read again for each token, the environment variable once.
///
/// This is the only test of this binary, because it changes the environment.
#[test]
fn token_source_file_env() {
    const VAR: &str = "GRAFT_TEST_IDENTITY_TOKEN";
    let tokio_rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let token = |source: &dyn IdentityTokenSource| tokio_rt.block_on(source.token("audience"));

    let dir = graft::testutil::tempdir().unwrap();
    let path = dir.path().join("token");
    let file = FileTokenSource::new(&path);
    let err = token(&file).unwrap_err().to_string();
    assert!(err.contains("token"), "{err}");
    for (content, expected) in [("first\n", "first"), ("second", "second")] {
        std::fs::write(&path, content).unwrap();
        assert_eq!(token(&file).unwrap(), expected);
    }
    for content in ["", " \n", "secret words", "secret\nlines"] {
        std::fs::write(&path, content).unwrap();
        let err = token(&file).unwrap_err().to_string();
        assert!(!err.contains("secret"), "{err}");
    }
    std::fs::write(&path, "third").unwrap();
    assert_eq!(token(&file).unwrap(), "third");

    assert!(EnvTokenSource::new(VAR).is_err());
    // SAFETY: no other thread of this process reads or writes the environment
    // meanwhile: this is its only test, and the runtime above has only the
    // threads of its blocking pool, which are idle.
    unsafe { std::env::set_var(VAR, "first") };
    let env = EnvTokenSource::new(VAR).unwrap();
    // SAFETY: as above.
    unsafe { std::env::set_var(VAR, "second") };
    assert_eq!(token(&env).unwrap(), "first");
    assert_eq!(token(&env).unwrap(), "first");
    assert_eq!(token(&EnvTokenSource::new(VAR).unwrap()).unwrap(), "second");
    assert!(!format!("{env:?}").contains("first"));
}
