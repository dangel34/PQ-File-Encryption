//! X-Wing KEM glue (`KEM_VARIANT_XWING`).
//!
//! X-Wing (draft-connolly-cfrg-xwing-kem) combines ML-KEM-768 and X25519
//! with a SHA3-256 combiner that also binds the X25519 ciphertext and public
//! key, so it stays secure if either component holds. It is the KEM behind
//! age's `age1pq1` recipients and HPKE's MLKEM768-X25519. The implementation
//! is RustCrypto's `x-wing` crate; this module only adapts it to pqfile's
//! secret-handling conventions:
//!
//! - private keys are the 32-byte X-Wing seed, read by reference so no
//!   stray copy is left on the stack (the crate zeroizes its own copy);
//! - shared secrets are moved straight into a [`LockedSecret`] and the
//!   crate's copy is wiped;
//! - decapsulation rejects non-contributory X25519 shares (an all-zero DH
//!   output), as age and the CFRG draft do, but by *implicit rejection*:
//!   it returns a fresh random key instead of an error, exactly like ML-KEM.
//!   That key can never unwrap a session key or authenticate a chunk, so a
//!   rejected ciphertext fails the same way, at the same point, as a wrong
//!   key - and the anonymous multi-recipient trial loops keep going instead
//!   of aborting on one bad slot.

use x_wing::{
    DecapsulationKeyRejectNonContrib as XWingDk, Decapsulator, Encapsulate,
    EncapsulationKey as XWingEk, KeyExport, KeyInit, TryDecapsulate,
};
use zeroize::Zeroize;

use crate::error::PqfileError;
use crate::format::{XWING_CT_LEN, XWING_EK_LEN, XWING_SEED_LEN};
use crate::secret::LockedSecret;

pub(crate) type DecapsulationKey = XWingDk;
pub(crate) type EncapsulationKey = XWingEk;

/// Builds the decapsulation key from a 32-byte X-Wing seed.
pub(crate) fn dk_from_seed(seed: &[u8]) -> Result<DecapsulationKey, PqfileError> {
    if seed.len() != XWING_SEED_LEN {
        return Err(PqfileError::InvalidKeyLength {
            expected: XWING_SEED_LEN,
            got: seed.len(),
        });
    }
    XWingDk::new_from_slice(seed).map_err(|_| PqfileError::InvalidKeyLength {
        expected: XWING_SEED_LEN,
        got: seed.len(),
    })
}

/// The 1216-byte public key (`ML-KEM-768 EK || X25519 pk`) for a seed.
pub(crate) fn ek_bytes_from_seed(seed: &[u8]) -> Result<Vec<u8>, PqfileError> {
    Ok(ek_bytes(&dk_from_seed(seed)?))
}

/// The 1216-byte public key belonging to an expanded decapsulation key.
pub(crate) fn ek_bytes(dk: &DecapsulationKey) -> Vec<u8> {
    dk.encapsulation_key().to_bytes().to_vec()
}

/// Generates a fresh random 32-byte X-Wing seed.
pub(crate) fn random_seed() -> Result<zeroize::Zeroizing<[u8; XWING_SEED_LEN]>, PqfileError> {
    let mut seed = zeroize::Zeroizing::new([0u8; XWING_SEED_LEN]);
    getrandom::fill(seed.as_mut()).map_err(|_| PqfileError::EncryptionFailure)?;
    Ok(seed)
}

/// Parses and validates a public key (ML-KEM-768 modulus check included).
pub(crate) fn parse_ek(raw: &[u8]) -> Result<EncapsulationKey, PqfileError> {
    if raw.len() != XWING_EK_LEN {
        return Err(PqfileError::InvalidKeyLength {
            expected: XWING_EK_LEN,
            got: raw.len(),
        });
    }
    XWingEk::try_from(raw)
        .map_err(|_| PqfileError::InvalidPem("invalid X-Wing public key".to_owned()))
}

/// Encapsulates to `ek`, returning `(ciphertext, shared secret)`.
pub(crate) fn encapsulate(ek: &EncapsulationKey) -> (Vec<u8>, LockedSecret<32>) {
    let (ct, mut ss) = ek.encapsulate();
    let mut out = LockedSecret::<32>::zeroed();
    out.copy_from_slice(ss.as_slice());
    ss.as_mut_slice().zeroize();
    (ct.as_slice().to_vec(), out)
}

/// Decapsulates `ct`. See the module docs for the implicit-rejection rule.
pub(crate) fn decapsulate(
    dk: &DecapsulationKey,
    ct: &[u8],
) -> Result<LockedSecret<32>, PqfileError> {
    if ct.len() != XWING_CT_LEN {
        return Err(PqfileError::InvalidKeyLength {
            expected: XWING_CT_LEN,
            got: ct.len(),
        });
    }
    let ct: &x_wing::Ciphertext = ct.try_into().expect("length checked above");
    let mut out = LockedSecret::<32>::zeroed();
    match dk.try_decapsulate(ct) {
        Ok(mut ss) => {
            out.copy_from_slice(ss.as_slice());
            ss.as_mut_slice().zeroize();
        }
        Err(x_wing::DecapsulationError) => {
            getrandom::fill(&mut out[..]).map_err(|_| PqfileError::DecryptionFailure)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let seed = random_seed().unwrap();
        let dk = dk_from_seed(seed.as_slice()).unwrap();
        let ek = parse_ek(&ek_bytes_from_seed(seed.as_slice()).unwrap()).unwrap();
        let (ct, ss) = encapsulate(&ek);
        assert_eq!(ct.len(), XWING_CT_LEN);
        assert_eq!(&decapsulate(&dk, &ct).unwrap()[..], &ss[..]);
    }

    #[test]
    fn wrong_key_gives_unrelated_secret() {
        let ek = parse_ek(&ek_bytes_from_seed(&[1u8; 32]).unwrap()).unwrap();
        let other = dk_from_seed(&[2u8; 32]).unwrap();
        let (ct, ss) = encapsulate(&ek);
        assert_ne!(&decapsulate(&other, &ct).unwrap()[..], &ss[..]);
    }

    /// A low-order X25519 point makes the DH output all-zero. That share is
    /// rejected implicitly: random output, never the combiner's value.
    #[test]
    fn non_contributory_share_is_implicitly_rejected() {
        let seed = [7u8; 32];
        let dk = dk_from_seed(&seed).unwrap();
        let mut ct = vec![0u8; XWING_CT_LEN]; // X25519 part = u-coordinate 0
        ct[..1088].fill(0x42);
        let a = decapsulate(&dk, &ct).unwrap();
        let b = decapsulate(&dk, &ct).unwrap();
        assert_ne!(&a[..], &b[..], "rejected shares must not be deterministic");
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(dk_from_seed(&[0u8; 31]).is_err());
        assert!(parse_ek(&[0u8; XWING_EK_LEN - 1]).is_err());
        let dk = dk_from_seed(&[0u8; 32]).unwrap();
        assert!(decapsulate(&dk, &[0u8; 10]).is_err());
    }

    /// Known-answer test against the official X-Wing vectors
    /// (draft-connolly-cfrg-xwing-kem, `spec/test-vectors.json`, vendored in
    /// `tests/data/`): seed -> public key, and ciphertext -> shared secret
    /// through this module's own decapsulation path.
    #[test]
    fn draft_known_answer_vectors() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/xwing-draft-vectors.json")).unwrap();
        let vectors = json.as_array().unwrap();
        assert_eq!(vectors.len(), 3);
        for v in vectors {
            let field = |k: &str| unhex(v[k].as_str().unwrap());
            let sk = field("sk");
            assert_eq!(ek_bytes_from_seed(&sk).unwrap(), field("pk"));
            let dk = dk_from_seed(&sk).unwrap();
            assert_eq!(
                &decapsulate(&dk, &field("ct")).unwrap()[..],
                &field("ss")[..]
            );
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
