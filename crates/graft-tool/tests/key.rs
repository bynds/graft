#![cfg(feature = "signer-software")]

use std::process::{Command, Output};

use graft::trust::{alg::SigAlg, key::PublicKeyRecord};

fn graft_tool(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_graft-tool"))
        .args(args)
        .output()
        .unwrap()
}

fn field<'a>(stdout: &'a str, name: &str) -> &'a str {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap()
        .trim()
}

#[test]
fn key_generate_and_show() {
    let dir = tempfile::tempdir().unwrap();
    for alg in [
        "pair-mldsa65-p256",
        "pair-mldsa65-ed25519",
        "pair-mldsa65-p384",
    ] {
        let path = dir.path().join(alg);
        let path = path.to_str().unwrap();
        let generate = [
            "key", "generate", "--alg", alg, "--label", "ci", "--out", path,
        ];

        let generated = graft_tool(&generate);
        assert!(generated.status.success());
        let stdout = String::from_utf8(generated.stdout.clone()).unwrap();
        let record: PublicKeyRecord = field(&stdout, "public key:").parse().unwrap();
        assert_eq!(record.label, "ci");
        assert_eq!(record.validate().unwrap().name(), alg);
        let key_id = record.key_id().unwrap();
        assert_eq!(field(&stdout, "key id:"), key_id.to_string());
        assert_eq!(field(&stdout, "fingerprint:"), key_id.fingerprint());
        assert!(!stdout.contains("gs1:"), "the secret key is not printed");

        let shown = graft_tool(&["key", "show", path]);
        assert!(shown.status.success());
        assert_eq!(shown.stdout, generated.stdout);

        // The file is not overwritten.
        let secret = std::fs::read(path).unwrap();
        let again = graft_tool(&generate);
        assert!(!again.status.success());
        assert!(again.stdout.is_empty());
        assert_eq!(std::fs::read(path).unwrap(), secret);
    }
}

#[test]
fn key_generate_defaults_to_p384() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    let path = path.to_str().unwrap();
    let output = graft_tool(&["key", "generate", "--label", "", "--out", path]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let record: PublicKeyRecord = field(&stdout, "public key:").parse().unwrap();
    assert_eq!(record.validate(), Ok(SigAlg::PairMlDsa65P384));
    assert_eq!(record.public_key.len(), 2049);

    let help = graft_tool(&["key", "generate", "--help"]);
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("[default: pair-mldsa65-p384]"));
}

#[test]
fn key_generate_rejects_other_algorithms() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    let path = path.to_str().unwrap();
    let output = graft_tool(&[
        "key", "generate", "--alg", "p256", "--label", "", "--out", path,
    ]);
    assert!(!output.status.success());
    assert!(!dir.path().join("key").exists());
}
