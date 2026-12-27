#![cfg(all(feature = "cleaner", feature = "signer-software"))]

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};

use graft::{
    core::LogId,
    remote::RemoteConfig,
    trust::{
        fixtures::RemoteLog,
        key::PublicKeyRecord,
        payload::{Op, Succession},
    },
};

struct Setup {
    dir: tempfile::TempDir,
    old: RemoteLog,
    new: RemoteLog,
}

/// The last commit of `log`, and that `other` is what it is about.
fn succession(log: &RemoteLog, other: &RemoteLog) -> Succession {
    let last = log.content.last().unwrap();
    Succession {
        log: other.log().clone(),
        anchor: other.anchor(),
        through_lsn: last.lsn,
        through_hash: last.commit_hash.clone().unwrap().into(),
    }
}

impl Setup {
    /// A remote on the file system with a retired log and its successor.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote").to_str().unwrap().to_owned();
        let remote = Arc::new(RemoteConfig::Fs { root }.build().unwrap());
        let mut old = RemoteLog::new(remote.clone(), LogId::random());
        let mut new = RemoteLog::new(remote, LogId::random());
        let pages = [(1, 1), (2, 2)];
        let tokio = tokio::runtime::Runtime::new().unwrap();
        tokio.block_on(async {
            old.push_genesis().await;
            old.push_pages(2, &pages).await;
            new.push_genesis().await;
            new.push_pages(2, &pages).await;
            new.push_ops([Op::Succeed(succession(&old, &old))]).await;
            old.push_ops([Op::Retire(succession(&old, &new))]).await;
        });
        let key = PublicKeyRecord {
            alg: old.key.alg().into(),
            public_key: old.key.public_key().clone(),
            label: "root".into(),
        };
        std::fs::write(dir.path().join("keys"), format!("# root keys\n{key}\n")).unwrap();
        Self { dir, old, new }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn clean(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_graft-tool"))
            .arg("clean")
            .arg("--fs-root")
            .arg(self.path("remote"))
            .arg("--trusted-keys")
            .arg(self.path("keys"))
            .args(args)
            .output()
            .unwrap()
    }

    /// The files of the remote.
    fn files(&self) -> BTreeSet<PathBuf> {
        let mut files = BTreeSet::new();
        let mut dirs = vec![self.path("remote")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.insert(path);
                }
            }
        }
        files
    }

    fn has(&self, part: &str) -> bool {
        self.files()
            .iter()
            .any(|path| path.to_str().unwrap().contains(part))
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn clean_deletes_only_when_told_to() {
    let setup = Setup::new();
    let (old, new) = (setup.old.log().serialize(), setup.new.log().serialize());
    let before = setup.files();

    // Too recent for the default grace period. That is not a failure.
    let output = setup.clean(&["--delete"]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains(&format!("{old}: left alone: it was retired too recently")));
    assert!(stdout(&output).contains("0 deleted, 2 left alone, 0 failed"));
    assert_eq!(setup.files(), before);

    let output = setup.clean(&["--grace-days", "0"]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("dry run"));
    assert!(stdout(&output).contains(&format!("{old}: would be deleted: 3 commits and 1 seg")));
    assert_eq!(setup.files(), before);

    let output = setup.clean(&["--grace-days", "0", "--delete"]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains(&format!("{old}: deleted: 3 commits and 1 segments")));
    assert!(stdout(&output).contains(&format!("{new}: left alone: in use")));
    assert!(!setup.has(&format!("logs/{old}/")));
    assert!(setup.has(&format!("cleaner/{old}/record")));
    assert!(setup.has(&format!("cleaner/{old}/done")));
    // One segment and one record more than half of what there was.
    assert_eq!(setup.files().len(), before.len() - 4 + 2);

    // The empty directory of the log is not worth a word.
    let output = setup.clean(&["--grace-days", "0", "--delete"]);
    assert!(output.status.success(), "{output:?}");
    assert!(!stdout(&output).contains(&old));
}

#[test]
fn clean_fails_if_something_is_wrong() {
    let setup = Setup::new();
    let before = setup.files();
    let args = ["--grace-days", "0", "--delete"];

    let live = setup.new.log().serialize();
    let record = setup.path("remote/cleaner").join(live);
    std::fs::create_dir_all(&record).unwrap();
    std::fs::write(record.join("record"), "junk").unwrap();
    let output = setup.clean(&args);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Nothing was deleted"), "{stderr}");
    std::fs::remove_dir_all(setup.path("remote/cleaner")).unwrap();

    for keys in ["", "# none", "gk1:abc", "gs1:secret"] {
        std::fs::write(setup.path("keys"), keys).unwrap();
        let output = setup.clean(&args);
        assert!(!output.status.success());
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("secret:")
        );
    }
    std::fs::remove_file(setup.path("keys")).unwrap();
    assert!(!setup.clean(&args).status.success());
    assert_eq!(setup.files(), before);

    // A mistyped directory is not created, and a remote has to be given.
    let tool = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_graft-tool"));
        command.arg("clean").args(args).output().unwrap().status
    };
    let missing = setup.path("missing");
    let missing: &Path = &missing;
    let path = missing.to_str().unwrap();
    assert!(!tool(&["--fs-root", path, "--trusted-keys", path]).success());
    assert!(!missing.exists());
    assert!(!tool(&["--trusted-keys", path]).success());
    assert!(!tool(&["--bucket", "b", "--fs-root", path, "--trusted-keys", path]).success());
}
