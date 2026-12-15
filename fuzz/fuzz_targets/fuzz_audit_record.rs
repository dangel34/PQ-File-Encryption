//! Fuzzes the parsing of a decrypted audit-log entry: the record fields and
//! the `record || sig_len || sig` split that `verify_log` relies on to find
//! the bytes it checks the signature over.
//!
//! An entry is only parsed after decryption, so the `#[cfg(fuzzing)]` entry
//! point hands the split raw bytes rather than spending every exec in ML-KEM
//! and AEAD. Signature verification itself is `sign::verify_bytes_in` and is
//! not what this target exercises.
//!
//! Checks, beyond "never panics":
//! 1. The pieces tile the input exactly: record bytes, a 2-byte length,
//!    then a signature of that length, with nothing left over.
//! 2. Round trip: the parsed record re-serializes to exactly the record
//!    bytes the signature would be checked over, so what is verified is
//!    what is reported.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok((record, record_bytes, sig)) = pqfile::audit::fuzz_split_signed_blob(data) else {
        return;
    };
    assert_eq!(record_bytes.len() + 2 + sig.len(), data.len());
    assert_eq!(&data[..record_bytes.len()], record_bytes.as_slice());
    assert_eq!(&data[record_bytes.len() + 2..], sig.as_slice());

    let reserialized =
        pqfile::audit::fuzz_record_to_bytes(&record).expect("parsed record re-serializes");
    assert_eq!(reserialized, record_bytes, "audit record round trip");
});
