//! Fuzzes the PQFA archive manifest parser and the entry-path check that
//! runs on every entry before extraction.
//!
//! Anyone holding the recipient's public key can build an archive, so the
//! manifest is attacker-chosen even though it only arrives as authenticated
//! plaintext. The `#[cfg(fuzzing)]` entry points skip the encrypt/decrypt
//! round trip (which would spend nearly every exec in ML-KEM and AEAD) and
//! hand the parser raw bytes.
//!
//! Checks, beyond "never panics":
//! 1. Round trip: a manifest that parses re-serializes to exactly the bytes
//!    the parser consumed, so no field is silently dropped or altered.
//! 2. Path safety: every entry path `safe_dest` accepts resolves strictly
//!    inside the extraction directory, with no `..`, root or drive-prefix
//!    components.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::{Component, Path};

fuzz_target!(|data: &[u8]| {
    let Ok((entries, consumed)) = pqfile::archive::fuzz_read_manifest(data) else {
        return;
    };
    assert!(consumed <= data.len());

    let reserialized =
        pqfile::archive::fuzz_serialize_manifest(&entries).expect("parsed manifest re-serializes");
    assert_eq!(reserialized, &data[..consumed], "manifest round trip");

    let base = Path::new("fuzz-extract-root");
    for entry in &entries {
        let Ok(dest) = pqfile::archive::fuzz_safe_dest(base, &entry.path) else {
            continue;
        };
        let rel = dest
            .strip_prefix(base)
            .expect("accepted entry path stays under the extraction root");
        assert!(
            rel.components().all(|c| matches!(c, Component::Normal(_))),
            "accepted entry path {:?} resolved to {:?}",
            entry.path,
            dest
        );
    }
});
