pub mod state_tree;

use bytes::BytesMut;
use rand::{
    Rng, RngExt,
    distr::{
        StandardUniform,
        uniform::{self, SampleBorrow, SampleUniform, UniformInt, UniformSampler},
    },
    prelude::Distribution,
};

use crate::core::{
    page::{PAGESIZE, Page},
    pageidx::PageIdx,
};

/// Creates a temporary directory for a test, deleted when it is dropped. Works
/// on wasm, where `tempfile::tempdir` panics.
pub fn tempdir() -> std::io::Result<tempfile::TempDir> {
    crate::local::fjall_storage::tempdir()
}

impl Page {
    pub fn test_filled(value: u8) -> Self {
        Page::from(&[value; PAGESIZE.as_usize()])
    }
}

impl Distribution<Page> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Page {
        let mut data = BytesMut::zeroed(PAGESIZE.as_usize());
        rng.fill(data.as_mut());
        data.freeze().try_into().unwrap()
    }
}

pub struct PageIdxSampler(UniformInt<u32>);

impl UniformSampler for PageIdxSampler {
    type X = PageIdx;

    fn new<B1, B2>(low: B1, high: B2) -> Result<Self, uniform::Error>
    where
        B1: SampleBorrow<Self::X> + Sized,
        B2: SampleBorrow<Self::X> + Sized,
    {
        let low = low.borrow().to_u32();
        let high = high.borrow().to_u32();
        Ok(Self(UniformInt::new(low, high)?))
    }

    fn new_inclusive<B1, B2>(low: B1, high: B2) -> Result<Self, uniform::Error>
    where
        B1: SampleBorrow<Self::X> + Sized,
        B2: SampleBorrow<Self::X> + Sized,
    {
        let low = low.borrow().to_u32();
        let high = high.borrow().to_u32();
        Ok(Self(UniformInt::new_inclusive(low, high)?))
    }

    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Self::X {
        PageIdx::must_new(self.0.sample(rng))
    }
}

impl SampleUniform for PageIdx {
    type Sampler = PageIdxSampler;
}

impl PageIdx {
    /// `must_new` is only defined for tests, regular code should use `try_new` and handle errors
    #[inline]
    pub const fn must_new(n: u32) -> Self {
        Self::try_new(n).expect("page index must be non-zero")
    }
}

/// Makes every fsync of the journal of the open store at `path` fail, as a
/// broken disk would. Writes to it still succeed, and are lost.
///
/// fjall has no hook for this. What it holds open is replaced by `/dev/null`,
/// which takes all writes and which the kernel refuses to sync.
#[cfg(target_os = "linux")]
pub fn break_journal_sync(path: &std::path::Path) {
    use std::{ffi::c_int, os::fd::AsRawFd};

    unsafe extern "C" {
        fn dup2(old: c_int, new: c_int) -> c_int;
    }

    let path = path.canonicalize().unwrap();
    let null = std::fs::File::options()
        .write(true)
        .open("/dev/null")
        .unwrap();
    assert!(null.sync_all().is_err(), "/dev/null can be synced");
    let mut replaced = 0;
    for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
        let entry = entry.unwrap();
        // The descriptor of this listing is gone by the end of it.
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        if target.parent() != Some(&path) || target.extension().is_none_or(|ext| ext != "jnl") {
            continue;
        }
        let journal: c_int = entry.file_name().to_str().unwrap().parse().unwrap();
        // SAFETY: both descriptors are open. The store keeps owning `journal`,
        // which refers to another file from here on.
        let result = unsafe { dup2(null.as_raw_fd(), journal) };
        assert_eq!(result, journal);
        replaced += 1;
    }
    assert_eq!(replaced, 1, "the store at {path:?} has one open journal");
}
