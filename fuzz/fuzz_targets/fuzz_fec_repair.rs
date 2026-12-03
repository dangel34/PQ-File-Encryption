#![no_main]
//! FEC sidecar parsing and repair. The sidecar is untrusted (it has no
//! integrity protection of its own), so header damage or a sidecar that
//! doesn't belong to the data must never panic or allocate unboundedly.
use std::io::Read;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let split = (split as usize * rest.len()) / 255;
    let (parity, ciphertext) = rest.split_at(split);
    if let Ok(mut reader) = pqfile::fec::FecRepairReader::new(ciphertext, parity) {
        let mut out = Vec::new();
        let _ = reader.read_to_end(&mut out);
    }
});
