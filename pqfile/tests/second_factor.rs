//! The unified second-factor API (`encrypt_stream_passphrase_with_factor` /
//! `decrypt_stream_passphrase_with_factor`) against the per-factor
//! functions it generalizes: same files, same errors.
#![allow(deprecated)] // covers the deprecated passphrase wrappers until 5.0

use pqfile::decrypt::{
    decrypt_stream_passphrase_fido2_with_limits, decrypt_stream_passphrase_keyfile_with_limits,
    decrypt_stream_passphrase_webauthn_prf_with_limits, decrypt_stream_passphrase_with_factor,
    decrypt_stream_passphrase_with_limits,
};
use pqfile::encrypt::{
    encrypt_stream_passphrase_fido2_with_params, encrypt_stream_passphrase_keyfile_with_params,
    encrypt_stream_passphrase_webauthn_prf_with_params, encrypt_stream_passphrase_with_factor,
    encrypt_stream_passphrase_with_params,
};
use pqfile::{PqfileError, SecondFactor};

// Cheap Argon2id parameters: these tests exercise plumbing, not the KDF.
const M: u32 = 8;
const T: u32 = 1;
const P: u32 = 1;
const PT: &[u8] = b"second factor plaintext";
const KEYFILE: &[u8] = b"keyfile bytes";
const HMAC: [u8; 32] = [0x11; 32];
const PRF: [u8; 32] = [0x22; 32];

fn factors() -> [SecondFactor<'static>; 4] {
    [
        SecondFactor::None,
        SecondFactor::Keyfile(KEYFILE),
        SecondFactor::Fido2(&HMAC),
        SecondFactor::WebauthnPrf(&PRF),
    ]
}

fn enc_new(f: SecondFactor<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encrypt_stream_passphrase_with_factor(
        "pw",
        f,
        M,
        T,
        P,
        PT.len() as u64,
        &mut &PT[..],
        &mut out,
    )
    .unwrap();
    out
}

fn enc_old(f: SecondFactor<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let n = PT.len() as u64;
    let r = &mut &PT[..];
    match f {
        SecondFactor::None => encrypt_stream_passphrase_with_params("pw", M, T, P, n, r, &mut out),
        SecondFactor::Keyfile(k) => {
            encrypt_stream_passphrase_keyfile_with_params("pw", k, M, T, P, n, r, &mut out)
        }
        SecondFactor::Fido2(h) => {
            encrypt_stream_passphrase_fido2_with_params("pw", h, M, T, P, n, r, &mut out)
        }
        SecondFactor::WebauthnPrf(p) => {
            encrypt_stream_passphrase_webauthn_prf_with_params("pw", p, M, T, P, n, r, &mut out)
        }
        _ => unreachable!(),
    }
    .unwrap();
    out
}

fn dec_new(ct: &[u8], f: SecondFactor<'_>) -> Result<Vec<u8>, PqfileError> {
    let mut out = Vec::new();
    decrypt_stream_passphrase_with_factor("pw", f, M, T, &mut &ct[..], &mut out).map(|()| out)
}

fn dec_old(ct: &[u8], f: SecondFactor<'_>) -> Result<Vec<u8>, PqfileError> {
    let mut out = Vec::new();
    let r = &mut &ct[..];
    match f {
        SecondFactor::None => decrypt_stream_passphrase_with_limits("pw", M, T, r, &mut out),
        SecondFactor::Keyfile(k) => {
            decrypt_stream_passphrase_keyfile_with_limits("pw", k, M, T, r, &mut out)
        }
        SecondFactor::Fido2(h) => {
            decrypt_stream_passphrase_fido2_with_limits("pw", h, M, T, r, &mut out)
        }
        SecondFactor::WebauthnPrf(p) => {
            decrypt_stream_passphrase_webauthn_prf_with_limits("pw", p, M, T, r, &mut out)
        }
        _ => unreachable!(),
    }
    .map(|()| out)
}

#[test]
fn new_and_old_functions_interoperate_for_every_factor() {
    for f in factors() {
        let new_ct = enc_new(f);
        let old_ct = enc_old(f);
        // Same header layout and flags byte (salt/nonce/ciphertext differ).
        assert_eq!(new_ct.len(), old_ct.len(), "{f:?}");
        assert_eq!(new_ct[..5], old_ct[..5], "{f:?}");
        for ct in [&new_ct, &old_ct] {
            assert_eq!(dec_new(ct, f).unwrap(), PT, "{f:?}");
            assert_eq!(dec_old(ct, f).unwrap(), PT, "{f:?}");
        }
    }
}

#[test]
fn mismatched_factor_errors_match_old_functions() {
    for want in factors() {
        let ct = enc_new(want);
        for given in factors() {
            if given.kind() == want.kind() {
                continue;
            }
            let new = format!("{:?}", dec_new(&ct, given).unwrap_err());
            let old = format!("{:?}", dec_old(&ct, given).unwrap_err());
            assert_eq!(new, old, "file {want:?}, given {given:?}");
            let expected = match (want, given) {
                (SecondFactor::Keyfile(_), _) => "KeyfileRequired",
                (SecondFactor::Fido2(_), _) => "Fido2Required",
                (SecondFactor::WebauthnPrf(_), _) => "WebauthnPrfRequired",
                (_, SecondFactor::Keyfile(_)) => "KeyfileNotRequired",
                (_, SecondFactor::Fido2(_)) => "Fido2NotRequired",
                _ => "WebauthnPrfNotRequired",
            };
            assert_eq!(new, expected);
        }
    }
}

#[test]
fn wrong_factor_value_is_decryption_failure() {
    let ct = enc_new(SecondFactor::Fido2(&HMAC));
    assert!(matches!(
        dec_new(&ct, SecondFactor::Fido2(&[0x33; 32])),
        Err(PqfileError::DecryptionFailure)
    ));
}

#[test]
fn empty_keyfile_is_rejected_like_the_old_function() {
    let mut out = Vec::new();
    let new = encrypt_stream_passphrase_with_factor(
        "pw",
        SecondFactor::Keyfile(&[]),
        M,
        T,
        P,
        0,
        &mut &[][..],
        &mut out,
    )
    .unwrap_err();
    assert!(out.is_empty(), "nothing written before the check");
    let old = encrypt_stream_passphrase_keyfile_with_params(
        "pw",
        &[],
        M,
        T,
        P,
        0,
        &mut &[][..],
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(new.to_string(), old.to_string());
    assert!(matches!(new, PqfileError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput));
}

#[test]
fn kdf_ceiling_is_enforced() {
    let ct = enc_new(SecondFactor::None);
    let mut out = Vec::new();
    let e = decrypt_stream_passphrase_with_factor(
        "pw",
        SecondFactor::None,
        M - 1,
        T,
        &mut &ct[..],
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(e, PqfileError::KdfLimitExceeded { .. }), "{e:?}");
}
