use std::{
    borrow::Cow,
    fmt::Debug,
    hash::{DefaultHasher, Hash, Hasher},
    mem,
    sync::Arc,
};

use bytes::BytesMut;
use graft::core::{
    PageIdx, VolumeId,
    byte_unit::ByteUnit,
    page::{PAGESIZE, Page},
    page_count::PageCount,
};
use graft::{
    GraftErr, LogicalErr,
    rt::runtime::Runtime,
    snapshot::Snapshot,
    volume_reader::{VolumeRead, VolumeReadRef, VolumeReader},
    volume_writer::{VolumeWrite, VolumeWriter},
};
use parking_lot::{Mutex, MutexGuard};
use sqlite_plugin::flags::{LockLevel, OpenOpts};

use crate::vfs::ErrCtx;

use super::VfsFile;

// The byte offset of the SQLite file change counter in the database file
const FILE_CHANGE_COUNTER_OFFSET: usize = 24;
const VERSION_VALID_FOR_NUMBER_OFFSET: usize = 92;
// The byte offsets of the file format versions, which are 2 in WAL mode
const FORMAT_VERSION_OFFSETS: [usize; 2] = [18, 19];

enum VolFileState {
    Idle,
    Shared { reader: VolumeReader },
    Reserved { writer: VolumeWriter },
    Committing,
}

impl VolFileState {
    fn name(&self) -> &'static str {
        match self {
            VolFileState::Idle => "Idle",
            VolFileState::Shared { .. } => "Shared",
            VolFileState::Reserved { .. } => "Reserved",
            VolFileState::Committing => "Committing",
        }
    }
}

impl Debug for VolFileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VolFileState::Idle => f.write_str("Idle"),
            VolFileState::Shared { reader } => {
                f.debug_tuple("Shared").field(reader.snapshot()).finish()
            }
            VolFileState::Reserved { writer } => {
                f.debug_tuple("Reserved").field(writer.snapshot()).finish()
            }
            VolFileState::Committing => f.write_str("Committing"),
        }
    }
}

pub struct VolFile {
    runtime: Runtime,
    pub tag: String,
    pub vid: VolumeId,
    opts: OpenOpts,

    reserved: Arc<Mutex<()>>,
    state: VolFileState,
}

impl Debug for VolFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolFile")
            .field("tag", &self.tag)
            .field("vid", &self.vid)
            .field("state", &self.state)
            .finish()
    }
}

impl VolFile {
    pub fn new(
        runtime: Runtime,
        tag: String,
        vid: VolumeId,
        opts: OpenOpts,
        reserved: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            runtime,
            tag,
            vid,
            opts,
            reserved,
            state: VolFileState::Idle,
        }
    }

    pub fn snapshot_or_latest(&self) -> Result<Snapshot, ErrCtx> {
        match &self.state {
            VolFileState::Idle => Ok(self.runtime.volume_snapshot(&self.vid)?),
            VolFileState::Shared { reader } => Ok(reader.snapshot().clone()),
            VolFileState::Reserved { writer } => Ok(writer.snapshot().clone()),
            VolFileState::Committing => Err(ErrCtx::InvalidVolumeState),
        }
    }

    pub fn page_count(&self) -> Result<PageCount, ErrCtx> {
        match &self.state {
            VolFileState::Idle => {
                let snapshot = self.runtime.volume_snapshot(&self.vid)?;
                Ok(self.runtime.snapshot_pages(&snapshot)?)
            }
            VolFileState::Shared { reader } => Ok(reader.page_count()),
            VolFileState::Reserved { writer } => Ok(writer.page_count()),
            VolFileState::Committing => Err(ErrCtx::InvalidVolumeState),
        }
    }

    /// Releases the reserved lock, which this connection holds.
    fn release_reserved(&self) {
        // TODO: find a way to assert that this thread actually owns the lock
        assert!(self.reserved.is_locked(), "reserved lock must be locked");
        // SAFETY: only called when leaving the Reserved state, so we hold the lock
        // SAFETY: we depend on the connection not being passed
        // between threads while holding the lock
        unsafe { self.reserved.force_unlock() };
    }

    pub fn is_idle(&self) -> bool {
        matches!(self.state, VolFileState::Idle)
    }

    /// Whether this connection has a write transaction that is not committed.
    pub fn is_writing(&self) -> bool {
        matches!(
            self.state,
            VolFileState::Reserved { .. } | VolFileState::Committing
        )
    }

    pub fn opts(&self) -> OpenOpts {
        self.opts
    }

    pub fn switch_volume(&mut self, vid: &VolumeId) -> Result<(), ErrCtx> {
        self.runtime.tag_replace(&self.tag, vid.clone())?;
        self.vid = vid.clone();
        Ok(())
    }

    pub fn reader(&self) -> Result<VolumeReadRef<'_>, ErrCtx> {
        match &self.state {
            VolFileState::Idle => Ok(VolumeReadRef::Reader(Cow::Owned(
                self.runtime.volume_reader(self.vid.clone())?,
            ))),
            VolFileState::Shared { reader, .. } => Ok(VolumeReadRef::Reader(Cow::Borrowed(reader))),
            VolFileState::Reserved { writer, .. } => Ok(VolumeReadRef::Writer(writer)),
            VolFileState::Committing => Err(ErrCtx::InvalidVolumeState),
        }
    }
}

/// Hashes `value` with the same result everywhere: `SQLite` writes the change
/// counter that is made from it into the database.
///
/// `DefaultHasher` has a fixed seed. Lengths and discriminants are pointer
/// sized, so they are widened to what they are on 64-bit targets.
fn stable_hash(value: &impl Hash) -> u64 {
    struct Portable(DefaultHasher);

    impl Hasher for Portable {
        fn finish(&self) -> u64 {
            self.0.finish()
        }

        fn write(&mut self, bytes: &[u8]) {
            self.0.write(bytes);
        }

        fn write_usize(&mut self, value: usize) {
            self.0.write_u64(value as u64);
        }

        fn write_isize(&mut self, value: isize) {
            self.0.write_i64(value as i64);
        }
    }

    let mut hasher = Portable(DefaultHasher::new());
    value.hash(&mut hasher);
    hasher.finish()
}

/// The page at `offset` and the offset within it, if the page holds all of `len`.
fn locate(offset: usize, len: usize) -> Result<(PageIdx, ByteUnit), ErrCtx> {
    let page = ((offset / PAGESIZE.as_usize()) + 1)
        .try_into()
        .map_err(|_| ErrCtx::Unsupported("a file this large"))?;
    let local_offset = offset % PAGESIZE;
    if local_offset + len > PAGESIZE {
        return Err(ErrCtx::Unsupported("a page size other than 4096"));
    }
    Ok((page, local_offset))
}

impl VfsFile for VolFile {
    fn readonly(&self) -> bool {
        false
    }

    fn in_memory(&self) -> bool {
        false
    }

    fn lock(&mut self, level: LockLevel) -> Result<(), ErrCtx> {
        match level {
            LockLevel::Unlocked => {
                // SQLite should never request an Unlocked lock
                unreachable!("bug: invalid request lock(Unlocked)");
            }
            LockLevel::Shared => {
                if let VolFileState::Idle = self.state {
                    // Transition Idle -> Shared
                    let reader = self.runtime.volume_reader(self.vid.clone())?;
                    self.state = VolFileState::Shared { reader };
                } else {
                    tracing::error!("invalid lock request Shared in state {}", self.state.name());
                    return Err(ErrCtx::InvalidLockTransition);
                }
            }
            LockLevel::Reserved => {
                if let VolFileState::Shared { ref reader } = self.state {
                    // Transition Shared -> Reserved

                    // Ensure that this VolFile is not readonly
                    if self.opts.mode().is_readonly() {
                        tracing::error!(
                            "invalid lock request: Shared -> Reserved: file is read-only"
                        );
                        return Err(ErrCtx::InvalidLockTransition);
                    }

                    // try to acquire the reserved lock or fail if another thread has it
                    let Some(reserved) = self.reserved.try_lock() else {
                        return Err(ErrCtx::Busy);
                    };

                    // check to see if the snapshot is latest. if it
                    // has changed we can immediately reject the lock upgrade
                    if !self
                        .runtime
                        .snapshot_is_latest(&self.vid, reader.snapshot())?
                    {
                        tracing::trace!("unable to lock: Shared -> Reserved: snapshot changed");
                        return Err(ErrCtx::BusySnapshot);
                    }

                    self.runtime.check_writable(&self.vid)?;
                    // convert the reader into a writer
                    self.state = VolFileState::Reserved {
                        writer: VolumeWriter::from(reader.clone()),
                    };

                    // Explicitly leak the reserved lock
                    // SAFETY: we depend on SQLite to release the lock when it's done
                    MutexGuard::leak(reserved);
                } else {
                    tracing::error!(
                        "invalid lock request Reserved in state {}",
                        self.state.name()
                    );
                    return Err(ErrCtx::InvalidLockTransition);
                }
            }
            LockLevel::Pending | LockLevel::Exclusive => {
                // SQLite only requests these transitions while we are in the
                // Reserved state, except in WAL mode, which is not supported
                if !matches!(self.state, VolFileState::Reserved { .. }) {
                    tracing::error!(
                        "invalid lock request {level:?} in state {}",
                        self.state.name()
                    );
                    return Err(ErrCtx::InvalidLockTransition);
                }
            }
        }

        Ok(())
    }

    fn unlock(&mut self, level: LockLevel) -> Result<(), ErrCtx> {
        match level {
            LockLevel::Unlocked => match self.state {
                VolFileState::Idle | VolFileState::Shared { .. } | VolFileState::Committing => {
                    self.state = VolFileState::Idle;
                }
                VolFileState::Reserved { .. } => {
                    // SQLite does this after an error. Dropping the writer
                    // rolls back, which is what it wants. An error here would
                    // leave SQLite unsure of the lock that it has, and the
                    // connection of no use until it is closed.
                    tracing::warn!("unlock request Unlocked in state Reserved; rolling back");
                    self.state = VolFileState::Idle;
                    self.release_reserved();
                }
            },
            LockLevel::Shared => {
                if let VolFileState::Reserved { writer } =
                    mem::replace(&mut self.state, VolFileState::Committing)
                {
                    // Transition Reserved -> Shared through the Committing state
                    // If we fail the commit, SQLite will subsequently issue an
                    // Unlocked request after handling the error

                    // Commit the writer, downgrading to a reader. The lock is
                    // released either way, as SQLite does not try again.
                    let result = writer.commit();
                    self.release_reserved();
                    self.state = VolFileState::Shared { reader: result? };
                } else {
                    tracing::error!(
                        "invalid unlock request Shared in state {}",
                        self.state.name()
                    );
                    return Err(ErrCtx::InvalidLockTransition);
                }
            }
            LockLevel::Reserved | LockLevel::Pending | LockLevel::Exclusive => {
                // SQLite should only request these transitions using the lock method
                unreachable!(
                    "bug: invalid unlock request {:?} in state {}",
                    level,
                    self.state.name()
                );
            }
        }

        Ok(())
    }

    fn check_reserved_lock(&mut self) -> Result<bool, ErrCtx> {
        Ok(self.reserved.is_locked())
    }

    fn file_size(&mut self) -> Result<usize, ErrCtx> {
        size_in_bytes(self.page_count()?.to_usize() as u64)
    }

    fn read(&mut self, offset: usize, data: &mut [u8]) -> Result<usize, ErrCtx> {
        let (pageidx, local_offset) = locate(offset, data.len())?;

        // load the page
        let page = match &mut self.state {
            VolFileState::Idle => {
                // sqlite sometimes reads the database header without holding a
                // lock, in this case we are expected to read from the latest
                // snapshot
                match self.runtime.volume_reader(self.vid.clone()) {
                    Ok(reader) => reader.read_page(pageidx)?,
                    // It does so to open the database, which has to work, or
                    // no pragma could pin or pull the log, or leave it. A header of zeros
                    // tells nothing. Every statement that uses the database
                    // takes a lock first, which fails.
                    Err(GraftErr::Logical(
                        LogicalErr::AnchorPending { .. }
                        | LogicalErr::AnchorRequired { .. }
                        | LogicalErr::HeadPending { .. }
                        | LogicalErr::VolumeDiverged(_),
                    )) => {
                        data.fill(0);
                        return Ok(data.len());
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            VolFileState::Shared { reader } => reader.read_page(pageidx)?,
            VolFileState::Reserved { writer } => writer.read_page(pageidx)?,
            VolFileState::Committing => return Err(ErrCtx::InvalidVolumeState),
        };

        let range = local_offset.as_usize()..(local_offset + data.len()).as_usize();
        data.copy_from_slice(&page[range]);

        // check to see if SQLite is reading the file change counter, and if so,
        // overwrite it with a counter derived from the current snapshot
        if pageidx == PageIdx::FIRST
            && local_offset <= FILE_CHANGE_COUNTER_OFFSET
            && local_offset + data.len() >= FILE_CHANGE_COUNTER_OFFSET + 4
        {
            // find the location of the file change counter within the out buffer
            let fcc_offset = FILE_CHANGE_COUNTER_OFFSET - local_offset.as_usize();

            // compute the file change counter by hashing the snapshot.
            let snapshot = self.snapshot_or_latest()?;
            let hash = stable_hash(&snapshot);
            let change_counter = &hash.to_be_bytes()[..4];

            // write the latest change counter to the buffer
            data[fcc_offset..fcc_offset + 4].copy_from_slice(change_counter);
        }

        Ok(data.len())
    }

    fn truncate(&mut self, size: usize) -> Result<(), ErrCtx> {
        let VolFileState::Reserved { writer, .. } = &mut self.state else {
            tracing::error!("must hold reserved lock to truncate");
            return Err(ErrCtx::InvalidVolumeState);
        };

        if !size.is_multiple_of(PAGESIZE.as_usize()) {
            return Err(ErrCtx::Unsupported("a page size other than 4096"));
        }
        let pages: PageCount = (size / PAGESIZE.as_usize())
            .try_into()
            .map_err(|_| ErrCtx::Unsupported("a file this large"))?;

        writer.soft_truncate(pages)?;
        Ok(())
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> Result<usize, ErrCtx> {
        let VolFileState::Reserved { writer, .. } = &mut self.state else {
            tracing::error!("must hold reserved lock to write");
            return Err(ErrCtx::InvalidVolumeState);
        };

        let (page_idx, local_offset) = locate(offset, data.len())?;

        // a database whose header says so would be opened in WAL mode from now on
        if page_idx == PageIdx::FIRST
            && local_offset == 0
            && FORMAT_VERSION_OFFSETS
                .iter()
                .any(|&at| data.get(at).is_some_and(|&version| version > 1))
        {
            return Err(ErrCtx::Unsupported("WAL mode"));
        }

        // if this is a write to the first page, and the write only changes the
        // file change counter and the version valid for number, we can ignore this write
        if page_idx == PageIdx::FIRST && data.len() == PAGESIZE && local_offset == 0 {
            let existing: Page = writer.read_page(page_idx)?;

            debug_assert_eq!(data.len(), existing.len(), "page size mismatch");

            let fcc = FILE_CHANGE_COUNTER_OFFSET..FILE_CHANGE_COUNTER_OFFSET + 4;
            let vvf = VERSION_VALID_FOR_NUMBER_OFFSET..VERSION_VALID_FOR_NUMBER_OFFSET + 4;

            // check the header page is unchanged while ignoring the file change
            // counter and version valid for number
            let unchanged =
                // prefix [0,24)
                data[..fcc.start]           == existing[..fcc.start] &&
                // middle (28,92)
                data[fcc.end..vvf.start]    == existing[fcc.end..vvf.start] &&
                // suffix (96, end]
                data[vvf.end..]             == existing[vvf.end..];

            if unchanged {
                tracing::trace!(
                    "ignoring write to header page, as only file change counter and version valid for number changed"
                );
                return Ok(data.len());
            }
        }

        let page = if data.len() == PAGESIZE {
            // writing a full page
            Page::try_from(data).expect("data is a full page")
        } else {
            // writing a partial page
            // we need to read and then update the page
            let mut page: BytesMut = writer.read_page(page_idx)?.into();
            // SAFETY: we already verified that the write does not cross a page boundary
            let range = local_offset.as_usize()..(local_offset + data.len()).as_usize();
            page[range].copy_from_slice(data);
            page.try_into().expect("we did not change the page size")
        };

        writer.write_page(page_idx, page)?;
        Ok(data.len())
    }
}

/// The size of a file of `pages` pages. On a 32-bit target, a volume of 4 GiB
/// has no size that fits: a product that wraps would tell `SQLite` that the
/// database is smaller than it is, or empty, and `SQLite` would write over it.
fn size_in_bytes<T: TryFrom<u64>>(pages: u64) -> Result<T, ErrCtx> {
    pages
        .checked_mul(PAGESIZE.as_usize() as u64)
        .and_then(|bytes| T::try_from(bytes).ok())
        .ok_or(ErrCtx::Unsupported(
            "a database of this size on this target",
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As on a 32-bit target, where the size of a file is a `u32`.
    #[test]
    fn a_size_that_does_not_fit_is_an_error() {
        assert_eq!(size_in_bytes::<u32>(0).unwrap(), 0);
        assert_eq!(size_in_bytes::<u32>(100).unwrap(), 409_600);
        assert_eq!(size_in_bytes::<u32>(1_048_575).unwrap(), u32::MAX - 4095);
        // 4 GiB, which wraps to an empty file, and 100 pages more.
        for pages in [1_048_576, 1_048_676, u64::from(u32::MAX), u64::MAX] {
            assert!(size_in_bytes::<u32>(pages).is_err(), "{pages}");
        }
        assert_eq!(size_in_bytes::<u64>(1_048_576).unwrap(), 1 << 32);
        assert!(size_in_bytes::<usize>(u64::MAX).is_err());
    }

    /// The numbers are those of `DefaultHasher` on a 64-bit target. The test
    /// runs on wasm too.
    #[test]
    fn hashes_do_not_depend_on_the_pointer_size() {
        let value = (vec![1u8, 2, 3], Some("text"), [7u64].as_slice(), -3isize);
        #[cfg(target_pointer_width = "64")]
        {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            assert_eq!(stable_hash(&value), hasher.finish());
        }
        assert_eq!(stable_hash(&value), 11_714_476_663_631_616_630);
    }
}
