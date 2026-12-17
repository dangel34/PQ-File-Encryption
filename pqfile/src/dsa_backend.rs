//! Backend-agnostic ML-DSA-65 operations.
//!
//! Every ML-DSA call in `sign.rs` goes through [`DsaBackend`] instead of
//! constructing `ml-dsa`'s typed keys directly, so the backend can be swapped
//! without touching those call sites. `MlDsaBackend` (the RustCrypto `ml-dsa`
//! crate) is always compiled in and is the default. `LibcruxDsaBackend`
//! (Cryspen's `libcrux-ml-dsa`) is available behind the opt-in `dsa-libcrux`
//! feature. `pqfile/tests/dsa_oracle.rs` proves the two agree byte-for-byte on
//! FIPS 204 (key generation from a seed and deterministic signing), so
//! switching backends never changes a key or signature.
//!
//! Verification claim: libcrux-ml-dsa's README says only its field arithmetic,
//! NTT polynomial arithmetic and serialization are verified with hax/F*, not
//! the whole signing path. Describe this backend as "partially verified".
//!
//! pqfile ships ML-DSA-65 only, so the trait has no parameter-set argument
//! (unlike [`crate::kem_backend::KemBackend`]).

/// ML-DSA-65 seed length (FIPS 204 `xi`).
pub(crate) const SEED_LEN: usize = 32;

/// Why a signature did not verify.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DsaVerifyError {
    /// The signature bytes do not decode (bad hint encoding, wrong length).
    Malformed,
    /// The signature decodes but does not verify for this key, message and
    /// context.
    Failed,
}

/// Backend-agnostic ML-DSA-65 operations. All methods take and return raw
/// bytes, so no backend-specific typed key crosses this boundary.
pub(crate) trait DsaBackend {
    /// A signing key expanded from its 32-byte seed. Both backends wipe it on
    /// drop.
    type Prepared;

    /// Expands `seed` into a signing key (FIPS 204 `ML-DSA.KeyGen_internal`).
    fn prepare(seed: &[u8; SEED_LEN]) -> Self::Prepared;

    /// The encoded verifying key (1952 bytes) for a prepared signing key.
    fn verifying_key(sk: &Self::Prepared) -> Vec<u8>;

    /// Deterministic signing (FIPS 204 hedged signing with `rnd` = 32 zero
    /// bytes) of `msg` under context string `ctx`. `Err(())` only for a context
    /// over 255 bytes or a rejection-sampling loop that never ends in practice.
    fn sign_deterministic(sk: &Self::Prepared, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, ()>;

    /// Verifies `sig` over `msg` under `ctx`. `vk` must already be
    /// length-checked by the caller (any 1952-byte string decodes).
    fn verify(vk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), DsaVerifyError>;
}

#[cfg(not(feature = "dsa-libcrux"))]
pub(crate) type ActiveDsaBackend = ml_backend::MlDsaBackend;
#[cfg(feature = "dsa-libcrux")]
pub(crate) type ActiveDsaBackend = libcrux_backend::LibcruxDsaBackend;

/// Decodes `sig` with `ml-dsa`'s parser, which rejects a malformed hint
/// encoding. Both backends call this first, so a malformed signature gives
/// the same error ([`DsaVerifyError::Malformed`]) whichever backend is active.
/// `ml-dsa` is always a dependency, so this costs no extra crate.
fn decode_sig(sig: &[u8]) -> Result<ml_dsa::Signature<ml_dsa::MlDsa65>, DsaVerifyError> {
    ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig).map_err(|_| DsaVerifyError::Malformed)
}

#[cfg(not(feature = "dsa-libcrux"))]
pub(crate) mod ml_backend {
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, SigningKey, VerifyingKey,
    };

    use super::{decode_sig, DsaBackend, DsaVerifyError, SEED_LEN};
    use crate::sign::VK_LEN;

    pub(crate) struct MlDsaBackend;

    impl DsaBackend for MlDsaBackend {
        /// With the `zeroize` feature (always on for pqfile) `SigningKey`
        /// wipes itself on drop. `sign.rs` boxes it.
        type Prepared = SigningKey<MlDsa65>;

        fn prepare(seed: &[u8; SEED_LEN]) -> Self::Prepared {
            SigningKey::<MlDsa65>::from_seed(&(*seed).into())
        }

        fn verifying_key(sk: &Self::Prepared) -> Vec<u8> {
            let vk: EncodedVerifyingKey<MlDsa65> = sk.verifying_key().encode();
            vk.as_slice().to_vec()
        }

        fn sign_deterministic(sk: &Self::Prepared, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, ()> {
            let sig = sk
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .map_err(|_| ())?;
            let encoded: EncodedSignature<MlDsa65> = sig.encode();
            Ok(encoded.as_slice().to_vec())
        }

        fn verify(vk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), DsaVerifyError> {
            let sig = decode_sig(sig)?;
            let vk_arr: &[u8; VK_LEN] = vk.try_into().map_err(|_| DsaVerifyError::Failed)?;
            let vk = VerifyingKey::<MlDsa65>::decode(vk_arr.into());
            if vk.verify_with_context(msg, ctx, &sig) {
                Ok(())
            } else {
                Err(DsaVerifyError::Failed)
            }
        }
    }
}

#[cfg(feature = "dsa-libcrux")]
pub(crate) mod libcrux_backend {
    use libcrux_ml_dsa::ml_dsa_65::{
        self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
    };
    use zeroize::Zeroize;

    use super::{decode_sig, DsaBackend, DsaVerifyError, SEED_LEN};
    use crate::sign::VK_LEN;

    pub(crate) struct LibcruxDsaBackend;

    /// A libcrux signing key plus its verifying key. libcrux has no zeroize
    /// support (its key types are plain byte arrays), so this wipes the
    /// 4032-byte expanded signing key itself on drop. Boxed so the key is not
    /// copied by moves once built. libcrux's key generation still leaves
    /// transient copies on its own stack, the same limitation the
    /// `kem-libcrux` backend documents.
    pub(crate) struct LibcruxPrepared {
        sk: Box<MLDSA65SigningKey>,
        vk: Box<MLDSA65VerificationKey>,
    }

    impl Drop for LibcruxPrepared {
        fn drop(&mut self) {
            self.sk.as_mut_slice().zeroize();
        }
    }

    impl DsaBackend for LibcruxDsaBackend {
        type Prepared = LibcruxPrepared;

        fn prepare(seed: &[u8; SEED_LEN]) -> LibcruxPrepared {
            let kp = ml_dsa_65::generate_key_pair(*seed);
            let mut sk = kp.signing_key;
            let prepared = LibcruxPrepared {
                sk: Box::new(sk.clone()),
                vk: Box::new(kp.verification_key),
            };
            sk.as_mut_slice().zeroize();
            prepared
        }

        fn verifying_key(sk: &LibcruxPrepared) -> Vec<u8> {
            sk.vk.as_slice().to_vec()
        }

        fn sign_deterministic(sk: &LibcruxPrepared, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, ()> {
            let sig = ml_dsa_65::sign(&sk.sk, msg, ctx, [0u8; 32]).map_err(|_| ())?;
            Ok(sig.as_slice().to_vec())
        }

        fn verify(vk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), DsaVerifyError> {
            // Same malformed-signature check as the default backend, so both
            // report the same error for the same input.
            decode_sig(sig)?;
            let vk_arr: [u8; VK_LEN] = vk.try_into().map_err(|_| DsaVerifyError::Failed)?;
            let sig_arr = sig.try_into().map_err(|_| DsaVerifyError::Malformed)?;
            ml_dsa_65::verify(
                &MLDSA65VerificationKey::new(vk_arr),
                msg,
                ctx,
                &MLDSA65Signature::new(sig_arr),
            )
            .map_err(|_| DsaVerifyError::Failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_context_binding() {
        let seed = [7u8; SEED_LEN];
        let sk = ActiveDsaBackend::prepare(&seed);
        let vk = ActiveDsaBackend::verifying_key(&sk);
        assert_eq!(vk.len(), crate::sign::VK_LEN);
        let sig = ActiveDsaBackend::sign_deterministic(&sk, b"msg", b"ctx").unwrap();
        assert_eq!(
            sig,
            ActiveDsaBackend::sign_deterministic(&sk, b"msg", b"ctx").unwrap(),
            "deterministic signing must repeat"
        );
        assert_eq!(ActiveDsaBackend::verify(&vk, b"msg", b"ctx", &sig), Ok(()));
        assert_eq!(
            ActiveDsaBackend::verify(&vk, b"msg", b"other", &sig),
            Err(DsaVerifyError::Failed)
        );
        assert_eq!(
            ActiveDsaBackend::verify(&vk, b"msh", b"ctx", &sig),
            Err(DsaVerifyError::Failed)
        );
        assert_eq!(
            ActiveDsaBackend::verify(&vk, b"msg", b"ctx", &sig[..10]),
            Err(DsaVerifyError::Malformed)
        );
    }

    #[test]
    fn overlong_context_is_an_error() {
        let sk = ActiveDsaBackend::prepare(&[1u8; SEED_LEN]);
        assert!(ActiveDsaBackend::sign_deterministic(&sk, b"m", &[0u8; 256]).is_err());
    }
}
