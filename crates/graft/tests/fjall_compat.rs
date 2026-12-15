#![cfg(feature = "testutil")]

//! A local store written by fjall 3.0.1 opens and reads correctly with the
//! fjall version this build uses.

use std::{fs, path::Path, sync::Arc};

use graft::{
    core::{LogId, PageCount, PageIdx, VolumeId, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig},
    rt::runtime::Runtime,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn read_pages(runtime: &Runtime, vid: &VolumeId) -> (PageCount, Vec<Page>) {
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    let pages = (1..=reader.page_count().to_u32())
        .map(|idx| reader.read_page(PageIdx::try_new(idx).unwrap()).unwrap())
        .collect();
    (reader.page_count(), pages)
}

/// The fixture was written by graft with fjall 3.0.1 (commit 02f9b8e) against
/// an fs remote. Remote LSN 1 holds pages 1-3 (A1, A2, A3), remote LSN 2
/// overwrites page 2 (B2); both were pushed, and every keyspace was then
/// flushed to tables. Local LSN 3 writes pages 3 and 4 (C3, C4) and was not
/// pushed; it is only in the journal.
#[test]
fn store_written_by_fjall_3_0_1_opens_and_reads() {
    let dir = tempfile::tempdir().unwrap();
    copy_tree(
        Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/fjall-3.0.1"
        )),
        dir.path(),
    );
    let vid: VolumeId = "5rMKcm2XLF-32vLtFJxgRbPF".parse().unwrap();
    let log: LogId = "74ghU7TrEw-3PATvX3s3j3ZU".parse().unwrap();
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote: Arc<Remote> = Arc::new(
        RemoteConfig::Fs {
            root: dir.path().join("remote").to_str().unwrap().into(),
        }
        .build()
        .unwrap(),
    );
    let runtime_on = |storage: Arc<FjallStorage>| {
        Runtime::new(tokio.handle().clone(), remote.clone(), storage, None, false)
    };
    let filled =
        |fills: &[u8]| -> Vec<Page> { fills.iter().map(|&fill| Page::test_filled(fill)).collect() };

    {
        let runtime = runtime_on(Arc::new(
            FjallStorage::open(dir.path().join("store")).unwrap(),
        ));
        let volume = runtime.volume_get(&vid).unwrap();
        assert_eq!(volume.remote, log);
        assert_eq!(volume.sync().unwrap().remote, LSN::new(2));
        assert_eq!(
            read_pages(&runtime, &vid),
            (PageCount::new(4), filled(&[0xA1, 0xB2, 0xC3, 0xC4]))
        );
        let snapshot = runtime.volume_snapshot(&vid).unwrap();
        runtime.verify_snapshot_commit_hashes(&snapshot).unwrap();

        // Write and push with the new version on top of the old files.
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        writer
            .write_page(PageIdx::try_new(5).unwrap(), Page::test_filled(0xD5))
            .unwrap();
        writer.commit().unwrap();
        runtime.volume_push(vid.clone()).unwrap();
    }

    // Reopen: old tables plus journal and tables from the new version.
    let runtime = runtime_on(Arc::new(
        FjallStorage::open(dir.path().join("store")).unwrap(),
    ));
    let expected = (PageCount::new(5), filled(&[0xA1, 0xB2, 0xC3, 0xC4, 0xD5]));
    assert_eq!(read_pages(&runtime, &vid), expected);
    assert_eq!(
        runtime.volume_get(&vid).unwrap().sync().unwrap().remote,
        LSN::new(3)
    );

    // A fresh peer sees the same volume through the remote.
    let peer = runtime_on(Arc::new(FjallStorage::open_temporary().unwrap()));
    let pulled = peer.volume_open(None, None, Some(log)).unwrap();
    peer.volume_pull(pulled.vid.clone()).unwrap();
    assert_eq!(read_pages(&peer, &pulled.vid), expected);
}
