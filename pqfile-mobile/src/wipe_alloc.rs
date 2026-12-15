//! A global allocator that wipes every heap block before freeing it.
//!
//! This closes the uniffi return-value gap. Secrets *returned* to Kotlin or
//! Swift leave Rust through buffers that pqfile never gets to wipe:
//!
//! - a returned `String` (a private-key PEM, an age identity) is moved into a
//!   uniffi `RustBuffer` without a copy, and the foreign side later frees that
//!   buffer through `uniffi_rustbuffer_free`, a plain `drop`;
//! - a returned `Vec<u8>` (decrypted plaintext) or record (`KeyPair`) is
//!   serialized into a new buffer, so the original is dropped right away and
//!   the new buffer is later freed the same way.
//!
//! uniffi has no hook for either, but both end in the Rust allocator. Wiping
//! in `dealloc` covers them, and every other heap copy this library makes.
//!
//! What it cannot cover: the copies Kotlin and Swift make of the returned
//! value (a JVM `String` or Swift `String` cannot be wiped at all; a
//! `ByteArray` or `Data` can be overwritten by the app), and memory still
//! allocated when the process ends.
//!
//! Cost: one `memset` per freed block, which zeroize 1.9 does with a single
//! bulk write plus an optimization barrier on x86_64 and aarch64. That is
//! small next to the crypto for the buffers this library frees. On by
//! default through the `wipe-on-free` feature; turn the feature off if an
//! app links this crate as a Rust library alongside its own global
//! allocator (a binary can have only one).

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::MaybeUninit;

use zeroize::Zeroize;

/// [`System`], plus a wipe of each block before it is returned to the OS.
pub(crate) struct WipeOnFree;

/// Overwrites `len` bytes at `ptr` with zeros in a way the compiler cannot
/// remove, even right before the block is freed.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes, with no live references
/// into that range. The bytes may be uninitialized.
unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: the caller guarantees `len` writable bytes at `ptr` with no
    // other references; `MaybeUninit<u8>` allows uninitialized contents.
    let bytes = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), len) };
    bytes.zeroize();
}

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged. `dealloc` only adds a wipe of the block it is about to free,
// which the `GlobalAlloc::dealloc` contract makes exclusively ours.
// `realloc` is not overridden: the default allocates a new block, copies,
// then calls *this* `dealloc` on the old block, so a grown or shrunk buffer
// never leaves its old contents behind (`System::realloc` could free the old
// block unwiped).
unsafe impl GlobalAlloc for WipeOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged; the caller upholds `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as above.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by this allocator with `layout`, so it
        // is valid for `layout.size()` bytes, and the caller gives up all
        // access to it by deallocating.
        unsafe {
            wipe(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_the_block_including_spare_capacity() {
        let layout = Layout::from_size_align(4096, 16).unwrap();
        // SAFETY: a fresh block of `layout` from `System`, written, read and
        // freed within this test only.
        unsafe {
            let p = System.alloc(layout);
            assert!(!p.is_null());
            std::ptr::write_bytes(p, 0xA5, layout.size());
            wipe(p, layout.size());
            let bytes = std::slice::from_raw_parts(p, layout.size());
            assert!(bytes.iter().all(|&b| b == 0));
            System.dealloc(p, layout);
        }
    }

    #[test]
    fn wipe_of_zero_bytes_is_a_no_op() {
        // SAFETY: zero-length writes touch no memory.
        unsafe { wipe(std::ptr::NonNull::<u8>::dangling().as_ptr(), 0) };
    }

    #[test]
    fn allocator_round_trips_through_growth() {
        // Exercises alloc, the default realloc (alloc + copy + our dealloc)
        // and dealloc through the real global allocator when the feature is
        // on.
        let mut v: Vec<u8> = Vec::with_capacity(1);
        for i in 0..100_000u32 {
            v.push(i as u8);
        }
        assert_eq!(v.len(), 100_000);
        assert!(v.iter().enumerate().all(|(i, &b)| b == i as u8));
    }
}
