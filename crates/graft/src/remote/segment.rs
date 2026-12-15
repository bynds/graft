/*
 * Segments are sequences of compressed ZStd frames. All pages in a Segment is stored
 * in order by `PageIdx`.
 */

use std::io::{self, Read};

use crate::core::{
    PageCount, PageIdx,
    commit::SegmentFrameIdx,
    page::{PAGESIZE, Page},
};
use bytes::{Bytes, BytesMut};
use thin_vec::ThinVec;
use zstd::zstd_safe::{CCtx, CParameter, InBuffer, OutBuffer, zstd_sys::ZSTD_EndDirective};

/// The maximum number of pages per Frame.
/// At 4k per page this is 256k
pub(crate) const FRAME_MAX_PAGES: PageCount = PageCount::new(64);

/// The largest compressed frame a reader accepts, and so the most bytes one
/// page read requests.
///
/// A frame holds at most `FRAME_MAX_PAGES` pages, 256 KiB uncompressed.
/// Zstandard never expands its input by more than `ZSTD_compressBound`
/// allows (256 KiB + 1 KiB for this input); the frame header, block headers
/// and checksum add a few dozen bytes. Twice the uncompressed size leaves a
/// wide margin, and `SegmentBuilder` checks every frame it writes against
/// this bound.
pub(crate) const FRAME_MAX_BYTES: u64 = 2 * FRAME_MAX_PAGES.to_u32() as u64 * PAGESIZE.as_u64();

/// The most bytes one coalesced segment read requests: the size of 16
/// frames at `FRAME_MAX_BYTES`. A single frame always fits.
pub(crate) const SEGMENT_READ_MAX_BYTES: u64 = 16 * FRAME_MAX_BYTES;

/// The ZSTD compression level
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

pub struct SegmentBuilder {
    /// index of compressed frames
    frames: ThinVec<SegmentFrameIdx>,

    /// chunks of the resulting segment. each chunk represents a portion of the
    /// compressed stream of frames
    chunks: Vec<Bytes>,

    /// the compression context
    cctx: CCtx<'static>,

    /// the last pageidx; used to ensure pages are pushed in order and to build
    /// the frame index
    last_pageidx: Option<PageIdx>,

    /// the number of pages written to the current frame
    current_frame_pages: PageCount,

    /// the compressed size of current frame
    current_frame_bytes: u64,

    /// the active chunk
    chunk: Vec<u8>,
}

impl Default for SegmentBuilder {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl SegmentBuilder {
    pub fn new() -> Self {
        let mut cctx = CCtx::create();
        cctx.set_parameter(CParameter::ContentSizeFlag(false))
            .expect("BUG: failed to set content size flag");
        cctx.set_parameter(CParameter::ChecksumFlag(true))
            .expect("BUG: failed to set checksum flag");
        cctx.set_parameter(CParameter::CompressionLevel(ZSTD_COMPRESSION_LEVEL))
            .expect("BUG: failed to set compression level");
        Self {
            frames: Default::default(),
            chunks: Default::default(),
            cctx,
            last_pageidx: None,
            current_frame_pages: PageCount::ZERO,
            current_frame_bytes: 0,
            chunk: Vec::with_capacity(CCtx::out_size()),
        }
    }

    fn flush_chunk(&mut self) {
        let chunk = std::mem::replace(&mut self.chunk, Vec::with_capacity(CCtx::out_size()));
        self.chunks.push(chunk.into());
    }

    pub fn write(&mut self, pageidx: PageIdx, page: &Page) {
        if let Some(last_pageidx) = self.last_pageidx.replace(pageidx) {
            assert!(pageidx > last_pageidx, "Pages must be pushed in order")
        }

        let mut in_buf = InBuffer::around(page.as_ref());

        while in_buf.pos() < PAGESIZE {
            let start_pos = self.chunk.len();
            let mut out_buf = OutBuffer::around_pos(&mut self.chunk, start_pos);

            let pending_flush = self
                .cctx
                .compress_stream2(
                    &mut out_buf,
                    &mut in_buf,
                    ZSTD_EndDirective::ZSTD_e_continue,
                )
                .expect("BUG: failed to compress frame");

            self.current_frame_bytes += (out_buf.pos() - start_pos) as u64;

            if pending_flush > 0 && out_buf.pos() == out_buf.capacity() {
                // output buffer is full, swap chunks
                self.flush_chunk();
            }
        }

        self.current_frame_pages = self.current_frame_pages.saturating_incr();

        if self.current_frame_pages >= FRAME_MAX_PAGES {
            self.end_frame();
        }
    }

    fn end_frame(&mut self) {
        let mut in_buf = InBuffer::around(&[]);
        loop {
            let start_pos = self.chunk.len();
            let mut out_buf = OutBuffer::around_pos(&mut self.chunk, start_pos);

            let pending_flush = self
                .cctx
                .compress_stream2(&mut out_buf, &mut in_buf, ZSTD_EndDirective::ZSTD_e_end)
                .expect("BUG: failed to compress frame");

            self.current_frame_bytes += (out_buf.pos() - start_pos) as u64;

            if pending_flush == 0 {
                break;
            } else if out_buf.pos() == out_buf.capacity() {
                // output buffer is full, swap chunks
                self.flush_chunk();
            }
        }

        // Readers refuse a larger frame. Zstandard's expansion bound keeps
        // a frame of `FRAME_MAX_PAGES` pages far below it.
        assert!(
            self.current_frame_bytes <= FRAME_MAX_BYTES,
            "BUG: compressed frame of {} bytes exceeds FRAME_MAX_BYTES",
            self.current_frame_bytes
        );

        // record the frame
        self.frames.push(SegmentFrameIdx::new(
            self.current_frame_bytes,
            self.last_pageidx.expect("BUG: flushing empty frame"),
        ));

        // reset current frame vars
        self.current_frame_bytes = 0;
        self.current_frame_pages = PageCount::ZERO;
        self.cctx
            .reset(zstd::zstd_safe::ResetDirective::SessionOnly)
            .expect("BUG: failed to reset context");
    }

    pub fn finish(mut self) -> (ThinVec<SegmentFrameIdx>, Vec<Bytes>) {
        // flush the last frame if needed
        if self.current_frame_pages > 0 {
            self.end_frame();
        }

        let Self { mut chunks, chunk, frames, .. } = self;

        // flush the last chunk if it's non-empty
        if !chunk.is_empty() {
            chunks.push(chunk.into());
        }

        (frames, chunks)
    }
}

/// Decode complete pages from a range of consecutive Zstandard frames.
pub fn segment_frame_iter(frame: &[u8]) -> impl Iterator<Item = io::Result<Page>> + '_ {
    // Keep initialization and read failures in the iterator's error channel.
    let mut decoder = Some(zstd::stream::read::Decoder::with_buffer(frame));
    std::iter::from_fn(move || {
        let mut reader = match decoder.take()? {
            Ok(reader) => reader,
            Err(err) => return Some(Err(err)),
        };
        let mut page = BytesMut::zeroed(PAGESIZE.as_usize());
        match reader.read(&mut page) {
            Ok(0) => None,
            Err(err) => Some(Err(err)),
            Ok(n) => {
                if let Err(err) = reader.read_exact(&mut page[n..]) {
                    return Some(Err(err));
                }
                decoder = Some(Ok(reader));
                Some(Ok(Page::try_from(page).expect("allocated one full page")))
            }
        }
    })
}

#[cfg(test)]
mod test {
    use crate::pageidx;
    use test_log::test;

    use super::*;

    /// The reader's frame size bound covers the worst case the writer can
    /// produce: zstd's documented expansion bound for a full frame, and an
    /// actual full frame of incompressible pages.
    #[test]
    fn written_frames_fit_the_reader_bound() {
        let raw = FRAME_MAX_PAGES.to_usize() * PAGESIZE.as_usize();
        assert!(zstd::zstd_safe::compress_bound(raw) as u64 <= FRAME_MAX_BYTES);

        // xorshift64 output does not compress.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut segment = SegmentBuilder::new();
        for i in 1..=FRAME_MAX_PAGES.to_u32() {
            let mut page = BytesMut::zeroed(PAGESIZE.as_usize());
            for chunk in page.chunks_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_le_bytes());
            }
            segment.write(PageIdx::must_new(i), &Page::try_from(page).unwrap());
        }
        let (frames, _) = segment.finish();
        assert_eq!(frames.len(), 1);
        let size = frames[0].frame_size();
        assert!(size > raw as u64, "the pages compressed to {size} bytes");
        assert!(size <= FRAME_MAX_BYTES, "{size} bytes");
    }

    #[test]
    fn test_empty_segment() {
        let segment = SegmentBuilder::new();
        let (frames, chunks) = segment.finish();
        assert_eq!(frames.len(), 0);
        assert_eq!(chunks.len(), 0);
    }

    #[test]
    fn test_segment() {
        let mut segment = SegmentBuilder::new();

        // Push 1.5 frames worth of pages
        for i in 1..=96 {
            segment.write(PageIdx::must_new(i), &Page::test_filled(i as u8));
        }

        // Finish the segment
        let (frames, chunks) = segment.finish();

        // Check the frames and chunks
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].last_pageidx(), pageidx!(64));
        assert_eq!(frames[1].last_pageidx(), pageidx!(96));
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            chunks[0].len() as u64,
            frames[0].frame_size() + frames[1].frame_size()
        );

        // Read the pages back out and validate them using segment_frame_iter
        let data: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();

        // First frame: pages 1-64
        let frame1 = &data[..frames[0].frame_size() as usize];
        for (i, page) in segment_frame_iter(frame1).take(64).enumerate() {
            assert_eq!(page.unwrap(), Page::test_filled((i + 1) as u8));
        }

        // Second frame: pages 65-96
        let frame2 = &data[frames[0].frame_size() as usize..];
        for (i, page) in segment_frame_iter(frame2).take(32).enumerate() {
            assert_eq!(page.unwrap(), Page::test_filled((i + 65) as u8));
        }
    }

    #[test]
    fn test_segment_with_empty_pages() {
        let mut segment = SegmentBuilder::new();

        // Push 1.5 frames worth of 0 pages
        for i in 1..=96 {
            segment.write(PageIdx::must_new(i), &Page::EMPTY);
        }

        // Finish the segment
        let (frames, chunks) = segment.finish();

        // Check the frames and chunks
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].last_pageidx(), pageidx!(64));
        assert_eq!(frames[1].last_pageidx(), pageidx!(96));
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            chunks[0].len() as u64,
            frames[0].frame_size() + frames[1].frame_size()
        );

        // Read the pages back out and validate them using segment_frame_iter
        let data: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();

        // First frame: pages 1-64
        let frame1 = &data[..frames[0].frame_size() as usize];
        for page in segment_frame_iter(frame1).take(64) {
            assert_eq!(page.unwrap(), Page::EMPTY);
        }

        // Second frame: pages 65-96
        let frame2 = &data[frames[0].frame_size() as usize..];
        for page in segment_frame_iter(frame2).take(32) {
            assert_eq!(page.unwrap(), Page::EMPTY);
        }
    }
}
