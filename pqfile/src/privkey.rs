//! Shared KEM private-key loading.
//!
//! Decryption (`decrypt`), public-key derivation (`keys`) and key splitting
//! (`shamir`) all need the raw seed behind a KEM private key PEM, whether it
//! is plaintext, passphrase-encrypted (current or legacy Argon2id
//! parameters) or a hardware-key reference. [`with_kem_seed`] is the single
//! implementation of that decoding.

use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::error::PqfileError;
use crate::format::{
    HYBRID_SEED_LEN_768, KEM_VARIANT_1024, KEM_VARIANT_512, KEM_VARIANT_768,
    KEM_VARIANT_HYBRID_768, KEM_VARIANT_XWING, XWING_SEED_LEN,
};
use crate::hardware;
use crate::kem_backend::{ActiveKemBackend, KemBackend, KemSize};
use crate::keygen::{
    PRIV_ENC_TAG, PRIV_ENC_TAG_1024, PRIV_ENC_TAG_512, PRIV_ENC_TAG_HYBRID_768, PRIV_ENC_TAG_XWING,
    PRIV_TAG, PRIV_TAG_1024, PRIV_TAG_512, PRIV_TAG_HYBRID_768, PRIV_TAG_XWING,
};
use crate::passphrase;

/// Length of the 64-byte ML-KEM `(d || z)` seed.
const ML_KEM_SEED_LEN: usize = 64;

/// Whether [`with_kem_seed`] resolves hardware-key reference PEMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HardwareKeys {
    /// Load the seed a KEM hardware reference points at from the OS
    /// credential store.
    Load,
    /// Treat every hardware reference tag as unrecognised.
    Reject,
}

/// Where a recognised tag's seed comes from.
enum SeedSource {
    Plain,
    Encrypted,
    Hardware,
}

/// Maps a KEM private-key PEM tag to its variant and seed source, or `None`
/// for anything else (public keys, signing keys, hardware signing references,
/// and hardware KEM references under [`HardwareKeys::Reject`]).
fn classify(tag: &str, hardware_keys: HardwareKeys) -> Option<(u16, SeedSource)> {
    let hw = hardware_keys == HardwareKeys::Load;
    Some(match tag {
        PRIV_TAG_512 => (KEM_VARIANT_512, SeedSource::Plain),
        PRIV_TAG => (KEM_VARIANT_768, SeedSource::Plain),
        PRIV_TAG_1024 => (KEM_VARIANT_1024, SeedSource::Plain),
        PRIV_TAG_HYBRID_768 => (KEM_VARIANT_HYBRID_768, SeedSource::Plain),
        PRIV_TAG_XWING => (KEM_VARIANT_XWING, SeedSource::Plain),
        PRIV_ENC_TAG_512 => (KEM_VARIANT_512, SeedSource::Encrypted),
        PRIV_ENC_TAG => (KEM_VARIANT_768, SeedSource::Encrypted),
        PRIV_ENC_TAG_1024 => (KEM_VARIANT_1024, SeedSource::Encrypted),
        PRIV_ENC_TAG_HYBRID_768 => (KEM_VARIANT_HYBRID_768, SeedSource::Encrypted),
        PRIV_ENC_TAG_XWING => (KEM_VARIANT_XWING, SeedSource::Encrypted),
        hardware::HW_TAG_512 if hw => (KEM_VARIANT_512, SeedSource::Hardware),
        hardware::HW_TAG_768 if hw => (KEM_VARIANT_768, SeedSource::Hardware),
        hardware::HW_TAG_1024 if hw => (KEM_VARIANT_1024, SeedSource::Hardware),
        hardware::HW_TAG_HYBRID_768 if hw => (KEM_VARIANT_HYBRID_768, SeedSource::Hardware),
        hardware::HW_TAG_XWING if hw => (KEM_VARIANT_XWING, SeedSource::Hardware),
        _ => return None,
    })
}

/// The seed length every source must produce for `kem_variant`.
fn seed_len(kem_variant: u16) -> usize {
    match kem_variant {
        KEM_VARIANT_HYBRID_768 => HYBRID_SEED_LEN_768,
        KEM_VARIANT_XWING => XWING_SEED_LEN,
        _ => ML_KEM_SEED_LEN,
    }
}

/// Returns `seed` if it has the length `kem_variant` requires, else
/// `InvalidKeyLength { expected, got }`.
fn checked_seed(kem_variant: u16, seed: &[u8]) -> Result<&[u8], PqfileError> {
    let expected = seed_len(kem_variant);
    if seed.len() != expected {
        return Err(PqfileError::InvalidKeyLength {
            expected,
            got: seed.len(),
        });
    }
    Ok(seed)
}

/// Decodes a KEM private key PEM and runs `use_seed(kem_variant, seed)` on
/// its raw seed.
///
/// Handles every KEM private-key form pqfile writes:
/// - plaintext PEMs (seed is the PEM body, length-checked);
/// - passphrase-encrypted PEMs: `PassphraseRequired` without a passphrase,
///   otherwise the `passphrase` module's decryptors, which report
///   `WrongPassphrase`, `LegacyKeyFormat` (pre-4.0 Argon2id p=1 bodies, for
///   every variant but X-Wing) and `InvalidKeyLength` for a bad body;
/// - hardware-key references (under [`HardwareKeys::Load`]): the seed is
///   loaded from the OS credential store and length-checked.
///
/// The seed is only ever lent to `use_seed`: decrypted and hardware-loaded
/// seeds live in `Zeroizing` buffers that are wiped as soon as it returns,
/// and plaintext seeds are borrowed straight from the parsed PEM (itself
/// wiped on drop by `secret_pem`), so no extra copy is made here. Seeds are
/// always exactly [`seed_len`] bytes (64 for ML-KEM, 96 for hybrid, 32 for
/// X-Wing), so `use_seed` may convert them to fixed-size arrays.
///
/// Any other tag is handed to `unknown_tag(tag, body)`, which builds the
/// caller's own error so each caller keeps its historical message. A PEM
/// that does not parse is `InvalidPem` with the parser's message.
pub(crate) fn with_kem_seed<T>(
    privkey_pem: &str,
    passphrase: Option<&str>,
    hardware_keys: HardwareKeys,
    unknown_tag: impl FnOnce(&str, &[u8]) -> PqfileError,
    use_seed: impl FnOnce(u16, &[u8]) -> Result<T, PqfileError>,
) -> Result<T, PqfileError> {
    let parsed = crate::secret_pem::parse(privkey_pem)
        .map_err(|e| PqfileError::InvalidPem(e.to_string()))?;
    let (tag, body) = (parsed.tag(), parsed.contents());
    let Some((variant, source)) = classify(tag, hardware_keys) else {
        return Err(unknown_tag(tag, body));
    };
    match source {
        SeedSource::Plain => use_seed(variant, checked_seed(variant, body)?),
        SeedSource::Hardware => {
            let seed = hardware::load_seed(body)?;
            use_seed(variant, checked_seed(variant, &seed)?)
        }
        SeedSource::Encrypted => {
            let pp = passphrase.ok_or(PqfileError::PassphraseRequired)?;
            match variant {
                KEM_VARIANT_HYBRID_768 => {
                    let seed = passphrase::decrypt_hybrid_seed(body, pp)?;
                    use_seed(variant, seed.as_slice())
                }
                KEM_VARIANT_XWING => {
                    let seed = passphrase::decrypt_xwing_seed(body, pp)?;
                    use_seed(variant, seed.as_slice())
                }
                _ => {
                    let seed = passphrase::decrypt_seed(body, pp)?;
                    use_seed(variant, seed.as_slice())
                }
            }
        }
    }
}

/// Derives the raw public (encapsulation) key bytes for a KEM private seed:
/// the ML-KEM encapsulation key, `X25519 pk || ML-KEM-768 ek` for the hybrid
/// variant, or the X-Wing encapsulation key.
///
/// Errors: `InvalidKeyLength` if `seed` has the wrong length for
/// `kem_variant`, `UnsupportedKem` for an unknown variant.
pub(crate) fn kem_public_key_bytes(kem_variant: u16, seed: &[u8]) -> Result<Vec<u8>, PqfileError> {
    let bad_len = |expected: usize, got: usize| PqfileError::InvalidKeyLength { expected, got };
    let ml_kem = |size, seed: &[u8]| -> Result<Vec<u8>, PqfileError> {
        let s: &[u8; ML_KEM_SEED_LEN] = seed
            .try_into()
            .map_err(|_| bad_len(ML_KEM_SEED_LEN, seed.len()))?;
        Ok(ActiveKemBackend::ek_from_seed(size, s))
    };
    match kem_variant {
        KEM_VARIANT_512 => ml_kem(KemSize::Kem512, seed),
        KEM_VARIANT_768 => ml_kem(KemSize::Kem768, seed),
        KEM_VARIANT_1024 => ml_kem(KemSize::Kem1024, seed),
        KEM_VARIANT_HYBRID_768 => {
            if seed.len() != HYBRID_SEED_LEN_768 {
                return Err(bad_len(HYBRID_SEED_LEN_768, seed.len()));
            }
            let x25519_sk = X25519StaticSecret::from(
                <[u8; 32]>::try_from(&seed[..32])
                    .expect("seed length validated above; 32 bytes always available"),
            );
            let x25519_pk = X25519PublicKey::from(&x25519_sk);
            let mut out = x25519_pk.as_bytes().to_vec();
            out.extend_from_slice(&ml_kem(KemSize::Kem768, &seed[32..])?);
            Ok(out)
        }
        KEM_VARIANT_XWING => crate::xwing::ek_bytes_from_seed(seed),
        v => Err(PqfileError::UnsupportedKem(v)),
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Private-key PEM fixtures shared by the loader characterization tests
    //! in `decrypt`, `keys` and `shamir`. Each caller runs every case through
    //! its own entry point and compares the outcome against a table recorded
    //! before the loaders were consolidated, so error variants, messages and
    //! legacy/passphrase behaviour are pinned per caller.

    use std::sync::OnceLock;

    use pem::Pem;

    use crate::keygen::{
        keygen_bytes, keygen_bytes_hybrid_768, keygen_bytes_xwing, PRIV_ENC_TAG, PRIV_ENC_TAG_1024,
        PRIV_ENC_TAG_512, PRIV_ENC_TAG_HYBRID_768, PRIV_ENC_TAG_XWING, PRIV_TAG, PRIV_TAG_1024,
        PRIV_TAG_512, PRIV_TAG_HYBRID_768, PRIV_TAG_XWING,
    };

    /// One loader input: a PEM, the passphrase supplied with it, and the
    /// public key PEM it should map to (when it is a loadable key).
    pub(crate) struct Case {
        pub(crate) name: &'static str,
        pub(crate) pem: String,
        pub(crate) passphrase: Option<&'static str>,
        pub(crate) expect_pub: Option<String>,
    }

    fn body(pem_str: &str) -> Vec<u8> {
        pem::parse(pem_str).unwrap().contents().to_vec()
    }

    fn encode(tag: &str, body: Vec<u8>) -> String {
        pem::encode(&Pem::new(tag, body))
    }

    fn build() -> Vec<Case> {
        let mut cases = Vec::new();
        let mut push = |name, pem: String, passphrase, expect_pub: Option<&String>| {
            cases.push(Case {
                name,
                pem,
                passphrase,
                expect_pub: expect_pub.cloned(),
            })
        };

        let (p512, k512) = keygen_bytes(512, None).unwrap();
        let (p768, k768) = keygen_bytes(768, None).unwrap();
        let (p1024, k1024) = keygen_bytes(1024, None).unwrap();
        let (ph, kh) = keygen_bytes_hybrid_768(None).unwrap();
        let (px, kx) = keygen_bytes_xwing(None).unwrap();

        push("plain-512", k512.clone(), None, Some(&p512));
        push("plain-768", k768.clone(), None, Some(&p768));
        push("plain-1024", k1024.clone(), None, Some(&p1024));
        push("plain-hybrid", kh.clone(), None, Some(&ph));
        push("plain-xwing", kx.clone(), None, Some(&px));
        push(
            "plain-768-passphrase-ignored",
            k768.clone(),
            Some("unused"),
            Some(&p768),
        );

        let enc = |tag: &str, seed_pem: &str, f: &dyn Fn(&[u8]) -> Vec<u8>| {
            encode(tag, f(&body(seed_pem)))
        };
        let enc64 =
            |s: &[u8]| crate::passphrase::encrypt_seed(s.try_into().unwrap(), "pw").unwrap();
        let enc_h =
            |s: &[u8]| crate::passphrase::encrypt_hybrid_seed(s.try_into().unwrap(), "pw").unwrap();
        let enc_x =
            |s: &[u8]| crate::passphrase::encrypt_xwing_seed(s.try_into().unwrap(), "pw").unwrap();
        let e512 = enc(PRIV_ENC_TAG_512, &k512, &enc64);
        let e768 = enc(PRIV_ENC_TAG, &k768, &enc64);
        let e1024 = enc(PRIV_ENC_TAG_1024, &k1024, &enc64);
        let eh = enc(PRIV_ENC_TAG_HYBRID_768, &kh, &enc_h);
        let ex = enc(PRIV_ENC_TAG_XWING, &kx, &enc_x);

        push("enc-512", e512, Some("pw"), Some(&p512));
        push("enc-768", e768.clone(), Some("pw"), Some(&p768));
        push("enc-1024", e1024, Some("pw"), Some(&p1024));
        push("enc-hybrid", eh.clone(), Some("pw"), Some(&ph));
        push("enc-xwing", ex.clone(), Some("pw"), Some(&px));
        push("enc-768-no-passphrase", e768.clone(), None, None);
        push("enc-hybrid-no-passphrase", eh.clone(), None, None);
        push("enc-xwing-no-passphrase", ex.clone(), None, None);
        push("enc-768-wrong-passphrase", e768, Some("wrong"), None);
        push("enc-hybrid-wrong-passphrase", eh, Some("wrong"), None);
        push("enc-xwing-wrong-passphrase", ex, Some("wrong"), None);

        let legacy = |s: &[u8]| crate::passphrase::encrypt_secret_legacy_for_tests(s, "pw");
        let l768 = enc(PRIV_ENC_TAG, &k768, &legacy);
        push(
            "legacy-512",
            enc(PRIV_ENC_TAG_512, &k512, &legacy),
            Some("pw"),
            None,
        );
        push("legacy-768", l768.clone(), Some("pw"), None);
        push(
            "legacy-1024",
            enc(PRIV_ENC_TAG_1024, &k1024, &legacy),
            Some("pw"),
            None,
        );
        push(
            "legacy-hybrid",
            enc(PRIV_ENC_TAG_HYBRID_768, &kh, &legacy),
            Some("pw"),
            None,
        );
        push("legacy-768-wrong-passphrase", l768, Some("wrong"), None);
        // X-Wing keys postdate the p=4 migration: a p=1 body is just a wrong key.
        push(
            "legacy-xwing",
            enc(PRIV_ENC_TAG_XWING, &kx, &legacy),
            Some("pw"),
            None,
        );

        push(
            "corrupt-base64",
            "-----BEGIN ML-KEM-768 PRIVATE KEY-----\n!!!not base64!!!\n-----END ML-KEM-768 PRIVATE KEY-----\n".to_owned(),
            None,
            None,
        );
        push("not-pem", "hello".to_owned(), None, None);
        push("public-key-pem", p768.clone(), None, None);
        push(
            "signing-key-tag",
            encode("ML-DSA-65 PRIVATE KEY", vec![0u8; 32]),
            None,
            None,
        );
        push(
            "hw-signing-stub",
            encode(crate::hardware::HW_TAG_SIGNING, vec![0u8; 8]),
            None,
            None,
        );
        push(
            "hw-kem-stub-garbage",
            encode(crate::hardware::HW_TAG_768, vec![0xffu8; 3]),
            None,
            None,
        );
        push("short-768", encode(PRIV_TAG, vec![1u8; 63]), None, None);
        push("long-512", encode(PRIV_TAG_512, vec![1u8; 65]), None, None);
        push(
            "short-1024",
            encode(PRIV_TAG_1024, vec![1u8; 10]),
            None,
            None,
        );
        push(
            "short-hybrid",
            encode(PRIV_TAG_HYBRID_768, vec![1u8; 95]),
            None,
            None,
        );
        push(
            "short-xwing",
            encode(PRIV_TAG_XWING, vec![1u8; 31]),
            None,
            None,
        );
        push(
            "long-xwing",
            encode(PRIV_TAG_XWING, vec![1u8; 33]),
            None,
            None,
        );
        push(
            "enc-768-short-body",
            encode(PRIV_ENC_TAG, vec![1u8; 50]),
            Some("pw"),
            None,
        );
        push(
            "enc-hybrid-short-body",
            encode(PRIV_ENC_TAG_HYBRID_768, vec![1u8; 50]),
            Some("pw"),
            None,
        );
        push(
            "enc-xwing-short-body",
            encode(PRIV_ENC_TAG_XWING, vec![1u8; 50]),
            Some("pw"),
            None,
        );
        cases
    }

    /// The shared fixture set, built once per test binary (key generation and
    /// Argon2id are slow in debug builds).
    pub(crate) fn cases() -> &'static [Case] {
        static CASES: OnceLock<Vec<Case>> = OnceLock::new();
        CASES.get_or_init(build)
    }

    /// Runs `outcome` over every case and compares against `expected`
    /// (`(name, outcome)` pairs), reporting every mismatch at once.
    pub(crate) fn check(expected: &[(&str, &str)], outcome: impl Fn(&Case) -> String) {
        let cases = cases();
        let mut failures = Vec::new();
        let mut actual_table = String::new();
        for case in cases {
            let got = outcome(case);
            actual_table.push_str(&format!("({:?}, {:?}),\n", case.name, got));
            match expected.iter().find(|(n, _)| *n == case.name) {
                Some((_, want)) if *want == got => {}
                Some((_, want)) => {
                    failures.push(format!("{}: want {want:?}, got {got:?}", case.name))
                }
                None => failures.push(format!("{}: no expectation (got {got:?})", case.name)),
            }
        }
        assert_eq!(expected.len(), cases.len(), "table size\n{actual_table}");
        assert!(
            failures.is_empty(),
            "{}\n\nactual table:\n{actual_table}",
            failures.join("\n")
        );
    }

    /// Formats a loader result as `ok:<summary>` or the error's `Debug`.
    pub(crate) fn outcome<T>(
        r: Result<T, crate::error::PqfileError>,
        ok: impl FnOnce(T) -> String,
    ) -> String {
        match r {
            Ok(v) => format!("ok:{}", ok(v)),
            Err(e) => format!("{e:?}"),
        }
    }
}
