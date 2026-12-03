#![no_main]
//! Certificate and revocation-list parsing. The input is wrapped in the
//! right PEM tag so the fuzzer exercises the binary field parsers (which run
//! before any signature check) instead of bouncing off PEM decoding.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

fn ca_vk() -> &'static str {
    static CA: OnceLock<String> = OnceLock::new();
    CA.get_or_init(|| pqfile::sign::sign_keygen_bytes(None).expect("keygen").vk_pem)
}

fuzz_target!(|data: &[u8]| {
    let cert = pem::encode(&pem::Pem::new("PQFILE CERTIFICATE", data.to_vec()));
    let _ = pqfile::cert::verify_cert(ca_vk(), &cert, 0);
    let _ = pqfile::cert::cert_id(&cert);

    let list = pem::encode(&pem::Pem::new("PQFILE CERTIFICATE REVOCATION LIST", data.to_vec()));
    let _ = pqfile::cert::verify_revocation_list(ca_vk(), &list);
});
