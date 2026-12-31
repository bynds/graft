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
}

#[test]
fn legacy_cleaner_cannot_delete_either_log() {
    let setup = Setup::new();
    let files = setup.files();
    assert_ne!(setup.old.log(), setup.new.log());
    for args in [
        &["--delete"][..],
        &["--delete", "--grace-days", "0", "--json"],
    ] {
        let output = setup.clean(args);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("disabled"));
        assert_eq!(setup.files(), files);
    }
}

#[test]
fn clean_fails_if_something_is_wrong() {
    let setup = Setup::new();
    let before = setup.files();
    let args = ["--grace-days", "0", "--delete"];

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

/// A log that its host moved to a new one and retired, with the calls that a
/// host makes, not with commits made for a test.
#[test]
fn clean_after_a_host_moved_to_a_new_log() {
    use graft::{
        core::{PageIdx, VolumeId, page::Page},
        local::fjall_storage::FjallStorage,
        rt::runtime::{Runtime, RuntimeBuilder, Succeeded},
        trust::{alg::SigAlg, key_file::SecretKeyFile, locator::LogLocator},
        volume_reader::VolumeRead,
        volume_writer::VolumeWrite,
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("remote");
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "host".into()).unwrap());
    let open = || {
        let root = root.to_str().unwrap().to_owned();
        let remote = Arc::new(RemoteConfig::Fs { root }.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let builder = RuntimeBuilder::new(remote, storage).signer(key.clone());
        builder.require_signed(true).build().unwrap()
    };
    let write = |runtime: &Runtime, vid: &VolumeId, pages: &[(u32, u8)]| {
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        for (page, fill) in pages {
            let page = PageIdx::try_new(*page).unwrap();
            writer.write_page(page, Page::test_filled(*fill)).unwrap();
        }
        writer.commit().unwrap();
        runtime.volume_push(vid.clone()).unwrap();
    };
    let content = |runtime: &Runtime, vid: &VolumeId| -> Vec<Page> {
        let snapshot = runtime.volume_snapshot(vid).unwrap();
        runtime.snapshot_hydrate(snapshot.clone()).unwrap();
        runtime.verify_snapshot_commit_hashes(&snapshot).unwrap();
        runtime.verify_snapshot_trust(&snapshot).unwrap().unwrap();
        let reader = runtime.volume_reader(vid.clone()).unwrap();
        let pages = reader.page_count().iter();
        pages.map(|page| reader.read_page(page).unwrap()).collect()
    };
    let files = || {
        let mut files = BTreeSet::new();
        let mut dirs = vec![root.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.insert(
                        path.strip_prefix(&root)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                    );
                }
            }
        }
        files
    };
    let count = |part: &str| files().iter().filter(|name| name.contains(part)).count();

    // A log with some history, and pages that were replaced.
    let host = open();
    let old = host.volume_open(None, None, Some(LogId::random())).unwrap();
    host.trust_init(&old.remote, None).unwrap();
    write(&host, &old.vid, &[(1, 1), (2, 1), (3, 1)]);
    write(&host, &old.vid, &[(2, 2), (5, 2)]);
    write(&host, &old.vid, &[(1, 3)]);
    let expected = content(&host, &old.vid);
    assert_eq!(count("/segments/"), 3);
    let below_logs = || files().iter().all(|name| name.starts_with("logs/"));
    assert!(below_logs(), "{:?}", files());

    let Succeeded { volume: new, locator } = host.log_succeed(&old.vid).unwrap();
    let ticket = locator.to_string();
    host.log_retire(&new.remote).unwrap();
    assert_eq!(count("/segments/"), 3);

    // The old volume and its logs go from the host as well.
    host.volume_delete(&old.vid).unwrap();
    host.log_forget(&old.local).unwrap();
    host.log_forget(&old.remote).unwrap();
    assert!(host.reclaim().unwrap().pages > 0);

    let keys = dir.path().join("keys");
    std::fs::write(&keys, format!("{}\n", key.public_key())).unwrap();
    let clean = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_graft-tool"));
        command.arg("clean").arg("--fs-root").arg(&root);
        command.arg("--trusted-keys").arg(&keys).args(args);
        command.output().unwrap()
    };
    let before = files();
    let output = clean(&["--grace-days", "0", "--delete"]);
    assert!(!output.status.success());
    assert_eq!(files(), before);
    let audit = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_graft-tool"))
            .arg("audit")
            .arg("--fs-root")
            .arg(&root)
            .arg("--state")
            .arg(dir.path().join("private"))
            .arg("--observe")
            .arg(&ticket)
            .args(args)
            .output()
            .unwrap()
    };
    let first = audit(&["--initialize"]);
    assert!(first.status.success(), "{first:?}");
    assert!(!audit(&["--initialize"]).status.success());
    assert!(audit(&["--generation", "1"]).status.success());
    assert!(!audit(&["--generation", "1"]).status.success());
    assert_eq!(before, files());
    let fresh = open();
    let locator: LogLocator = ticket.parse().unwrap();
    fresh.pin_locator(&locator).unwrap();
    let peer = fresh.volume_open(None, None, Some(new.remote)).unwrap();
    fresh.volume_pull(peer.vid.clone()).unwrap();
    assert_eq!(content(&fresh, &peer.vid), expected);
}
