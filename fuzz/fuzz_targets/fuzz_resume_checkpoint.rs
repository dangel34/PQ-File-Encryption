#![no_main]
//! `encrypt --resume` checkpoint parsing (`<output>.pqfck`, read back from
//! disk on resume).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pqfile::resume::ResumeCheckpoint::from_bytes(data);
});
