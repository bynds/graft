//! The functions the worker calls. There is one engine for the instance.
//!
//! A call passes a request in a buffer from [`graft_alloc`], which the call
//! takes over, and gets the address of a response: its length as four
//! little-endian bytes and the response itself. The worker copies it and
//! returns it with [`graft_free`].
//!
//! A panic traps, and leaves the instance unusable.

use std::{cell::RefCell, sync::Arc};

use bytes::Bytes;

use crate::{
    engine::{Engine, Host},
    host::WorkerHost,
};

thread_local! {
    static ENGINE: RefCell<Engine> = RefCell::new(Engine::new(Host {
        s3: Arc::new(WorkerHost),
        credentials: Arc::new(WorkerHost),
    }));
}

unsafe extern "C" {
    fn __wasm_call_ctors();
}

/// Prepares the instance, where Rust does not do it. Newer versions link a
/// start file into the module that exports `_initialize`, as for every WASI
/// reactor. The host calls that one, or else this one, once and before
/// anything else.
///
/// It also keeps the linker from treating the module as a command, whose
/// every export would run the C library's constructors and destructors again.
#[unsafe(no_mangle)]
pub extern "C" fn graft_initialize() {
    // SAFETY: the linker defines this function, and it is called once.
    unsafe { __wasm_call_ctors() }
}

/// Allocates a buffer of `length` bytes for a request.
#[unsafe(no_mangle)]
pub extern "C" fn graft_alloc(length: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; length].into_boxed_slice()).cast()
}

/// Handles the request in the buffer and returns the response.
///
/// # Safety
///
/// `request` must come from `graft_alloc(length)` and not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graft_call(request: *mut u8, length: usize) -> *mut u8 {
    let request = std::ptr::slice_from_raw_parts_mut(request, length);
    // SAFETY: the caller hands over a buffer that `graft_alloc` made this way.
    let request = Bytes::from(unsafe { Box::from_raw(request) });
    let response = ENGINE.with_borrow_mut(|engine| engine.handle(request));
    let length = u32::try_from(response.len()).expect("a response fits in memory");
    let framed = [&length.to_le_bytes()[..], &response].concat();
    Box::into_raw(framed.into_boxed_slice()).cast()
}

/// Frees a response.
///
/// # Safety
///
/// `response` must come from `graft_call` and not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graft_free(response: *mut u8) {
    // SAFETY: a response starts with its length.
    let length = u32::from_le_bytes(unsafe { *response.cast::<[u8; 4]>() }) as usize;
    let response = std::ptr::slice_from_raw_parts_mut(response, 4 + length);
    // SAFETY: `graft_call` made it from a boxed slice of this length.
    drop(unsafe { Box::from_raw(response) });
}
