//! Generates the golden ciphertext files committed in `pqfile/tests/compat/`.
//!
//! Run once whenever a wire format changes (and update the relevant file) to regenerate:
//!
//!   cargo run --example gen_compat_vectors -p pqfile
//!
//! The generated files are committed to the repository. The `compat` integration
//! test suite decrypts each file on every CI push to catch silent regressions.
#![allow(deprecated)] // covers the deprecated passphrase wrappers until 5.0

use std::fs;
use std::path::Path;

use pqfile::encrypt::{
    encrypt_stream, encrypt_stream_compressed, encrypt_stream_multi, encrypt_stream_multi_anon,
    encrypt_stream_multi_anon_padded, encrypt_stream_passphrase_keyfile_with_params,
    encrypt_stream_passphrase_with_params, encrypt_stream_stealth,
};
use pqfile::format::CHUNK_SIZE;
use pqfile::keygen::{keygen_bytes, keygen_bytes_hybrid_768, keygen_bytes_xwing};
use pqfile::padding::{padme_length, PadmeReader};

const OUT_DIR: &str = "pqfile/tests/compat";
const PLAINTEXT: &[u8] = b"pqfile compat vector - do not change";

// v10 vectors: fixed passphrase/keyfile committed alongside the ciphertexts.
// Low-cost Argon2id parameters keep the compat suite fast while staying under
// the default decrypt ceiling (m <= 64 MiB, t <= 3).
const PASSPHRASE: &str = "pqfile compat vector passphrase";
const KEYFILE: &[u8] = b"pqfile compat vector keyfile contents";
const KDF_M_KIB: u32 = 8192;
const KDF_T_COST: u32 = 1;
const KDF_P_COST: u32 = 1;

// The Padme vector needs a plaintext whose padded length differs from its true
// length, otherwise the vector would not exercise the truncation path at all.
// 37 bytes pads to 40 (the 36-byte PLAINTEXT is already a Padme fixed point).
const PADME_PLAINTEXT: &[u8] = b"pqfile compat vector - do not change.";

fn write(dir: &Path, name: &str, data: &[u8]) {
    let path = dir.join(name);
    if path.exists() {
        println!("skip  (exists) {}", path.display());
        return;
    }
    fs::write(&path, data).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {}", path.display());
}

fn main() {
    let dir = Path::new(OUT_DIR);
    fs::create_dir_all(dir).expect("cannot create compat dir");

    // Store plaintext so the test can load it without hard-coding it.
    write(dir, "plaintext.bin", PLAINTEXT);

    // v2 - whole-file AEAD, ML-KEM-768
    {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let ct = pqfile::encrypt::encrypt_bytes(&pub_pem, PLAINTEXT).unwrap();
        write(dir, "v2_768.pqf", &ct);
        write(dir, "v2_768.priv.pem", priv_pem.as_bytes());
    }

    // v3 - 64 KiB chunked stream, ML-KEM-512
    {
        let (pub_pem, priv_pem) = keygen_bytes(512, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream(
            &pub_pem,
            PLAINTEXT.len() as u64,
            CHUNK_SIZE,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v3_512.pqf", &ct);
        write(dir, "v3_512.priv.pem", priv_pem.as_bytes());
    }

    // v3 - 64 KiB chunked stream, ML-KEM-1024
    {
        let (pub_pem, priv_pem) = keygen_bytes(1024, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream(
            &pub_pem,
            PLAINTEXT.len() as u64,
            CHUNK_SIZE,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v3_1024.pqf", &ct);
        write(dir, "v3_1024.priv.pem", priv_pem.as_bytes());
    }

    // v3 - hybrid X25519+ML-KEM-768
    {
        let (pub_pem, priv_pem) = keygen_bytes_hybrid_768(None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream(
            &pub_pem,
            PLAINTEXT.len() as u64,
            CHUNK_SIZE,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v3_hybrid.pqf", &ct);
        write(dir, "v3_hybrid.priv.pem", priv_pem.as_bytes());
    }

    // v3 - X-Wing (ML-KEM-768 + X25519), passphrase-protected private key
    {
        let (pub_pem, priv_pem) = keygen_bytes_xwing(Some(PASSPHRASE)).unwrap();
        let mut ct = Vec::new();
        encrypt_stream(
            &pub_pem,
            PLAINTEXT.len() as u64,
            CHUNK_SIZE,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v3_xwing.pqf", &ct);
        write(dir, "v3_xwing.priv.pem", priv_pem.as_bytes());
    }

    // v4 - multi-recipient (2 keys), ML-KEM-768
    {
        let (pub1, priv1) = keygen_bytes(768, None).unwrap();
        let (pub2, priv2) = keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream_multi(
            &[pub1.as_str(), pub2.as_str()],
            PLAINTEXT.len() as u64,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v4_multi.pqf", &ct);
        write(dir, "v4_multi.priv1.pem", priv1.as_bytes());
        write(dir, "v4_multi.priv2.pem", priv2.as_bytes());
    }

    // v5 - custom chunk size (8 KiB), ML-KEM-768
    {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream(
            &pub_pem,
            PLAINTEXT.len() as u64,
            8192,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v5_8k.pqf", &ct);
        write(dir, "v5_8k.priv.pem", priv_pem.as_bytes());
    }

    // v6 - zstd-compressed, ML-KEM-768 (native only; skipped on wasm)
    #[cfg(not(target_arch = "wasm32"))]
    {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream_compressed(
            &pub_pem,
            PLAINTEXT.len() as u64,
            CHUNK_SIZE,
            3,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v6_zstd.pqf", &ct);
        write(dir, "v6_zstd.priv.pem", priv_pem.as_bytes());
    }

    // v8 - anonymous multi-recipient (3 keys, mixed variants)
    {
        let (pub1, priv1) = keygen_bytes(512, None).unwrap();
        let (pub2, priv2) = keygen_bytes(768, None).unwrap();
        let (pub3, priv3) = keygen_bytes(1024, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream_multi_anon(
            &[pub1.as_str(), pub2.as_str(), pub3.as_str()],
            PLAINTEXT.len() as u64,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v8_anon.pqf", &ct);
        write(dir, "v8_anon.priv1.pem", priv1.as_bytes());
        write(dir, "v8_anon.priv2.pem", priv2.as_bytes());
        write(dir, "v8_anon.priv3.pem", priv3.as_bytes());
    }

    // v9 - padded anonymous multi-recipient (3 keys → 4 slots), ML-KEM-768
    {
        let (pub1, priv1) = keygen_bytes(768, None).unwrap();
        let (pub2, priv2) = keygen_bytes(768, None).unwrap();
        let (pub3, priv3) = keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream_multi_anon_padded(
            &[pub1.as_str(), pub2.as_str(), pub3.as_str()],
            PLAINTEXT.len() as u64,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v9_padded.pqf", &ct);
        write(dir, "v9_padded.priv1.pem", priv1.as_bytes());
        write(dir, "v9_padded.priv2.pem", priv2.as_bytes());
        write(dir, "v9_padded.priv3.pem", priv3.as_bytes());
    }

    // v10 - passphrase-only (Argon2id, no KEM)
    {
        let mut ct = Vec::new();
        encrypt_stream_passphrase_with_params(
            PASSPHRASE,
            KDF_M_KIB,
            KDF_T_COST,
            KDF_P_COST,
            PLAINTEXT.len() as u64,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v10_passphrase.pqf", &ct);
    }

    // v10 - passphrase + keyfile second factor (flags bit 0)
    {
        let mut ct = Vec::new();
        encrypt_stream_passphrase_keyfile_with_params(
            PASSPHRASE,
            KEYFILE,
            KDF_M_KIB,
            KDF_T_COST,
            KDF_P_COST,
            PLAINTEXT.len() as u64,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "v10_keyfile.pqf", &ct);
        write(dir, "v10_keyfile.bin", KEYFILE);
    }

    // Stealth - magic-free wire layout, ML-KEM-768. There is nothing on the
    // wire to auto-detect, so the private key and its variant are the vector's
    // required side channel, exactly as in real use.
    {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream_stealth(
            &pub_pem,
            PLAINTEXT.len() as u64,
            &mut { PLAINTEXT },
            &mut ct,
        )
        .unwrap();
        write(dir, "stealth_768.pqf", &ct);
        write(dir, "stealth_768.priv.pem", priv_pem.as_bytes());
    }

    // Padme-padded, ML-KEM-768: header carries the true length while the
    // payload carries padme_length(true) bytes; decrypt truncates back.
    {
        let real_len = PADME_PLAINTEXT.len() as u64;
        assert!(
            padme_length(real_len) > real_len,
            "PADME_PLAINTEXT must have a padded length larger than its true \
             length or the vector locks in nothing"
        );
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let mut reader = PadmeReader::new(PADME_PLAINTEXT, real_len);
        let mut ct = Vec::new();
        encrypt_stream(&pub_pem, real_len, CHUNK_SIZE, &mut reader, &mut ct).unwrap();
        write(dir, "padme_768.pqf", &ct);
        write(dir, "padme_768.priv.pem", priv_pem.as_bytes());
        write(dir, "padme_plaintext.bin", PADME_PLAINTEXT);
    }

    println!("done - test vectors written to {OUT_DIR}/");
}
