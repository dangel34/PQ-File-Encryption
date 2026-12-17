//! Cross-implementation oracle test for ML-DSA-65.
//!
//! pqfile's default ML-DSA backend is the RustCrypto `ml-dsa` crate; the
//! opt-in `dsa-libcrux` feature swaps in Cryspen's `libcrux-ml-dsa`. This test
//! checks the two crates against each other directly (both are dev-dependencies
//! here, whatever features are on) to prove, rather than assume, that switching
//! backends never changes a key or a signature. It is the signature-side twin
//! of `kem_oracle.rs`.
//!
//! For many random seeds, messages and context strings this:
//!
//! 1. Derives a key pair from the same 32-byte seed with both crates and checks
//!    the verifying keys match (`ML-DSA.KeyGen_internal(xi)` agrees).
//! 2. Signs deterministically (`rnd` = 32 zero bytes, the only way pqfile
//!    signs) with both crates and checks the signatures are byte-identical.
//! 3. Verifies each crate's signature with the other crate, and checks both
//!    reject it under a different context or a flipped message bit.

// libcrux-ml-dsa is a non-wasm32 dev-dependency (see Cargo.toml).
#![cfg(not(target_arch = "wasm32"))]

use libcrux_ml_dsa::ml_dsa_65 as lc;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Signature, SigningKey};

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("getrandom");
    out
}

fn random_len(max: usize) -> usize {
    let b: [u8; 4] = random();
    u32::from_le_bytes(b) as usize % (max + 1)
}

fn random_vec(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    getrandom::fill(&mut v).expect("getrandom");
    v
}

/// One full round: keygen, deterministic signing, cross-verification and
/// rejection checks, for a single seed/message/context triple.
fn check(seed: [u8; 32], msg: &[u8], ctx: &[u8]) {
    let rc_sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let rc_vk: EncodedVerifyingKey<MlDsa65> = rc_sk.verifying_key().encode();
    let lc_kp = lc::generate_key_pair(seed);
    assert_eq!(
        rc_vk.as_slice(),
        lc_kp.verification_key.as_slice(),
        "verifying keys derived from the same seed must match"
    );

    let rc_sig: EncodedSignature<MlDsa65> = rc_sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .expect("ml-dsa sign")
        .encode();
    let lc_sig = lc::sign(&lc_kp.signing_key, msg, ctx, [0u8; 32]).expect("libcrux sign");
    assert_eq!(
        rc_sig.as_slice(),
        lc_sig.as_slice(),
        "deterministic signatures must be byte-identical (msg len {}, ctx len {})",
        msg.len(),
        ctx.len()
    );

    // Cross-verification: libcrux verifies ml-dsa's signature and vice versa.
    // (The signatures are identical, so verifying each crate's own output with
    // the other crate covers both directions.)
    lc::verify(&lc_kp.verification_key, msg, ctx, &lc_sig).expect("libcrux verifies");
    let rc_parsed = Signature::<MlDsa65>::try_from(lc_sig.as_slice()).expect("ml-dsa parses");
    assert!(rc_sk
        .verifying_key()
        .verify_with_context(msg, ctx, &rc_parsed));

    // Both reject a different context.
    let mut other_ctx = ctx.to_vec();
    other_ctx.push(0x01);
    assert!(lc::verify(&lc_kp.verification_key, msg, &other_ctx, &lc_sig).is_err());
    assert!(!rc_sk
        .verifying_key()
        .verify_with_context(msg, &other_ctx, &rc_parsed));

    // Both reject a flipped message bit.
    if !msg.is_empty() {
        let mut bad = msg.to_vec();
        bad[0] ^= 1;
        assert!(lc::verify(&lc_kp.verification_key, &bad, ctx, &lc_sig).is_err());
        assert!(!rc_sk
            .verifying_key()
            .verify_with_context(&bad, ctx, &rc_parsed));
    }
}

#[test]
fn oracle_ml_dsa_65_random() {
    for _ in 0..24 {
        let msg = random_vec(random_len(4096));
        let ctx = random_vec(random_len(255));
        check(random(), &msg, &ctx);
    }
}

#[test]
fn oracle_ml_dsa_65_edge_cases() {
    // Empty message and context, the maximum context, and pqfile's own
    // domain context strings (see `sign::SigDomain`).
    check(random(), b"", b"");
    check(random(), b"x", &[0xAB; 255]);
    check([0u8; 32], b"all-zero seed", b"");
    check([0xFF; 32], b"all-ones seed", b"");
    for ctx in [
        &b"pqfile-v1/file-signature"[..],
        b"pqfile-v1/certificate",
        b"pqfile-v1/revocation-list",
        b"pqfile-v1/signcrypt",
        b"pqfile-v1/audit-record",
    ] {
        check(random(), b"domain context", ctx);
    }
}

#[test]
fn both_reject_overlong_context() {
    let seed: [u8; 32] = random();
    let rc_sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let lc_kp = lc::generate_key_pair(seed);
    let ctx = [0u8; 256];
    assert!(rc_sk.expanded_key().sign_deterministic(b"m", &ctx).is_err());
    assert!(lc::sign(&lc_kp.signing_key, b"m", &ctx, [0u8; 32]).is_err());
}
