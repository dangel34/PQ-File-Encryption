#![no_main]
//! `pqf1...` Bech32m recipient strings and Shamir share reconstruction:
//! both are pasted or loaded from user-supplied, possibly hostile, sources.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = pqfile::recipient_string::is_recipient_string(s);
        let _ = pqfile::recipient_string::decode_pubkey(s);
    }

    // Two shares built from the two halves of the input, under a valid tag.
    let (a, b) = data.split_at(data.len() / 2);
    let tag = pqfile::shamir::SHARE_TAG;
    let share_a = pem::encode(&pem::Pem::new(tag, a.to_vec()));
    let share_b = pem::encode(&pem::Pem::new(tag, b.to_vec()));
    let _ = pqfile::shamir::reconstruct_key(&[&share_a, &share_b]);
});
