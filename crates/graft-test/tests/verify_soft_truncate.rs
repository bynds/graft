use graft::{
    core::{LogId, PageCount, page::Page},
    pageidx,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};
use graft_test::GraftTestRuntime;

/// Shrinking permanently removes every page above the new count.
#[test]
fn test_soft_truncate() -> anyhow::Result<()> {
    graft_test::ensure_test_env();

    // create two nodes connected to the same remote
    let remote = LogId::random();
    let runtime1 = GraftTestRuntime::with_memory_remote();
    let runtime2 = runtime1.spawn_peer();

    let vid1 = runtime1.volume_open(None, None, Some(remote.clone()))?.vid;
    let vid2 = runtime2.volume_open(None, None, Some(remote.clone()))?.vid;

    let mut writer = runtime1.volume_writer(vid1.clone())?;
    writer.write_page(pageidx!(1), Page::test_filled(1))?;
    writer.write_page(pageidx!(2), Page::test_filled(2))?;
    writer.write_page(pageidx!(3), Page::test_filled(3))?;
    writer.commit()?;

    runtime1.volume_push(vid1.clone())?;
    let mut writer = runtime1.volume_writer(vid1.clone())?;
    writer.soft_truncate(PageCount::new(0))?;
    writer.commit()?;
    let mut writer = runtime1.volume_writer(vid1.clone())?;
    writer.soft_truncate(PageCount::new(3))?;
    writer.commit()?;
    runtime1.volume_push(vid1.clone())?;

    // Verify that page 3 is empty on the original volume
    let reader = runtime1.volume_reader(vid1.clone())?;
    let page = reader.read_page(pageidx!(3))?;
    assert!(page == Page::EMPTY);

    // The replica sees the same empty page.
    runtime2.volume_pull(vid2.clone())?;
    let reader = runtime2.volume_reader(vid2.clone())?;
    let page = reader.read_page(pageidx!(3))?;
    assert!(page == Page::EMPTY);

    // A push that ends on a truncate hiding a page written in the same push
    // removes the page on both nodes, even after regrowth.
    let mut writer = runtime1.volume_writer(vid1.clone())?;
    writer.write_page(pageidx!(3), Page::test_filled(4))?;
    writer.commit()?;
    let mut writer = runtime1.volume_writer(vid1.clone())?;
    writer.soft_truncate(PageCount::new(2))?;
    writer.commit()?;
    runtime1.volume_push(vid1.clone())?;
    let mut writer = runtime1.volume_writer(vid1.clone())?;
    writer.soft_truncate(PageCount::new(3))?;
    writer.commit()?;
    runtime1.volume_push(vid1.clone())?;

    let reader = runtime1.volume_reader(vid1)?;
    assert!(reader.read_page(pageidx!(3))? == Page::EMPTY);
    runtime2.volume_pull(vid2.clone())?;
    let reader = runtime2.volume_reader(vid2)?;
    assert!(reader.read_page(pageidx!(3))? == Page::EMPTY);

    // shutdown everything
    runtime1.shutdown().unwrap();
    runtime2.shutdown().unwrap();

    Ok(())
}
