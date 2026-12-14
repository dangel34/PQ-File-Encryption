//! age interoperability for X-Wing keys.
//!
//! age 1.3 and rage 0.13 added a post-quantum recipient type,
//! `mlkem768x25519` ([C2SP age spec](https://c2sp.org/age)). Its keys are
//! X-Wing keys:
//!
//! - an identity (`AGE-SECRET-KEY-PQ-1…`) is a Bech32-encoded 32-byte seed,
//!   expanded as SHAKE256(seed, 96) into an ML-KEM-768 seed and an X25519
//!   scalar;
//! - a recipient (`age1pq1…`) is the Bech32-encoded 1216-byte public key
//!   (`ML-KEM-768 EK || X25519 pk`).
//!
//! That is exactly what a pqfile X-Wing key holds, so these functions only
//! change the encoding; the key material passes through untouched. Reading
//! and writing `.age` files themselves is in `pqfile::age::file`, behind the
//! `age-files` feature.
//!
//! The Bech32 used is the original BIP 173 checksum (not Bech32m) with no
//! length limit, as the age spec requires. Decoding is strict: the checksum,
//! the human-readable prefix, the exact payload length and canonical
//! encoding (no stray padding bits) are all checked, and every public key is
//! validated as an X-Wing key before it is accepted.
//!
//! Secret handling: identity seeds are decoded straight into a zeroizing
//! buffer, identity strings are built in pre-sized zeroizing `String`s (so a
//! growing buffer never leaves a copy behind), and error messages never echo
//! the input.

#[cfg(feature = "age-files")]
pub mod file;
#[cfg(feature = "age-migrate")]
pub mod migrate;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Checksum, Fe1024, Fe32, Hrp};
use pem::Pem;
use zeroize::Zeroizing;

use crate::error::PqfileError;
use crate::format::{XWING_EK_LEN, XWING_SEED_LEN};
use crate::keygen::{PRIV_ENC_TAG_XWING, PRIV_TAG_XWING, PUB_TAG_XWING};

/// Recipient strings start with this (case-insensitive).
pub const RECIPIENT_PREFIX: &str = "age1pq1";
const RECIPIENT_HRP: &str = "age1pq";
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-PQ-";
/// Classic X25519 age identities: recognised only to give a clear error.
const CLASSIC_IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-1";
/// Plugin identities (YubiKey, TPM, ...): recognised only to give a clear error.
const PLUGIN_IDENTITY_PREFIX: &str = "AGE-PLUGIN-";
/// Room for a full age-keygen style file: two comment lines, the ~1960-char
/// recipient and the 77-char identity. Pre-sizing means the buffer holding
/// the identity is never reallocated (which would leave a stale copy).
const IDENTITY_FILE_CAPACITY: usize = 4096;
/// Identity files are a few lines; refuse anything absurdly large before
/// scanning it.
const MAX_IDENTITY_FILE_LEN: usize = 64 * 1024;

/// BIP 173 Bech32 with `CODE_LENGTH = usize::MAX`. The constants are those of
/// `bech32::Bech32`; only the length limit is lifted, because an `age1pq1`
/// recipient is ~1960 characters and the stock limit is 1023.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum AgeBech32 {}

impl Checksum for AgeBech32 {
    type MidstateRepr = u32;
    type CorrectionField = Fe1024;
    const ROOT_GENERATOR: Fe1024 = Fe1024::new([Fe32::P, Fe32::X]);
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = 24..=26;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = 6;
    const GENERATOR_SH: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    const TARGET_RESIDUE: u32 = 1;
}

fn invalid(msg: &str) -> PqfileError {
    PqfileError::InvalidPem(msg.to_owned())
}

fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// Returns `true` if `s` looks like an age post-quantum recipient
/// (`age1pq1…`). Does not validate it; use [`recipient_to_pem`] for that.
pub fn is_age_recipient(s: &str) -> bool {
    starts_with_ignore_case(s.trim(), RECIPIENT_PREFIX)
}

/// Returns `true` if `text` looks like an age identity file of any kind:
/// post-quantum, classic X25519, plugin, or an age-encrypted identity file.
/// Does not validate it. [`import_identity`] accepts only post-quantum
/// identities and explains why it refuses the others, so a caller can use
/// this to route every age file there.
pub fn is_age_identity(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("age-encryption.org/")
        || trimmed.starts_with("-----BEGIN AGE")
        || text.lines().any(|l| {
            let l = l.trim();
            starts_with_ignore_case(l, "AGE-SECRET-KEY-")
                || starts_with_ignore_case(l, PLUGIN_IDENTITY_PREFIX)
        })
}

/// Returns `true` if `prefix` (the first bytes of a file; 64 are enough) is
/// the start of an age-encrypted file, binary or ASCII-armored. Available
/// without the `age-files` feature, so callers can recognise an age file and
/// explain what to do with it.
pub fn is_age_file(prefix: &[u8]) -> bool {
    let trimmed = prefix
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &prefix[i..]);
    prefix.starts_with(b"age-encryption.org/")
        || trimmed.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}

/// Converts an age post-quantum recipient (`age1pq1…`, either case) into an
/// X-Wing public key PEM.
pub fn recipient_to_pem(recipient: &str) -> Result<String, PqfileError> {
    let recipient = recipient.trim();
    let checked = CheckedHrpstring::new::<AgeBech32>(recipient)
        .map_err(|_| invalid("invalid age recipient: bad Bech32 encoding or checksum"))?;
    if checked.hrp().to_lowercase() != RECIPIENT_HRP {
        return Err(invalid(
            "not an age post-quantum recipient (expected age1pq1…); classic age1… X25519 \
             recipients are not post-quantum and are not supported",
        ));
    }
    let ek: Vec<u8> = checked.byte_iter().collect();
    if ek.len() != XWING_EK_LEN {
        return Err(PqfileError::InvalidKeyLength {
            expected: XWING_EK_LEN,
            got: ek.len(),
        });
    }
    // Reject non-canonical encodings (stray padding bits), so one key has
    // exactly one valid string.
    if !encode_recipient(&ek)?.eq_ignore_ascii_case(recipient) {
        return Err(invalid("invalid age recipient: non-canonical encoding"));
    }
    crate::xwing::parse_ek(&ek)?;
    Ok(pem::encode(&Pem::new(PUB_TAG_XWING, ek)))
}

/// Converts an X-Wing public key PEM into its age recipient (`age1pq1…`).
pub fn pem_to_recipient(pub_pem: &str) -> Result<String, PqfileError> {
    let p = pem::parse(pub_pem).map_err(|e| PqfileError::InvalidPem(e.to_string()))?;
    if p.tag() != PUB_TAG_XWING {
        return Err(invalid(
            "only X-Wing public keys have an age recipient form (create one with \
             `pqfile keygen --xwing`)",
        ));
    }
    crate::xwing::parse_ek(p.contents())?;
    encode_recipient(p.contents())
}

fn encode_recipient(ek: &[u8]) -> Result<String, PqfileError> {
    let hrp = Hrp::parse(RECIPIENT_HRP).expect("'age1pq' is a valid hrp");
    bech32::encode_lower::<AgeBech32>(hrp, ek).map_err(|e| PqfileError::InvalidPem(e.to_string()))
}

/// Writes the uppercase `AGE-SECRET-KEY-PQ-1…` string for `seed` into `out`,
/// which must already have room for it.
fn write_identity(out: &mut String, seed: &[u8; XWING_SEED_LEN]) -> Result<(), PqfileError> {
    let hrp = Hrp::parse(IDENTITY_HRP).expect("valid hrp");
    let before = out.capacity();
    bech32::encode_upper_to_fmt::<AgeBech32, _>(out, hrp, seed)
        .map_err(|_| invalid("failed to encode age identity"))?;
    debug_assert_eq!(out.capacity(), before, "identity buffer reallocated");
    Ok(())
}

/// Decodes one `AGE-SECRET-KEY-PQ-1…` line into its 32-byte seed.
fn decode_identity(line: &str) -> Result<Zeroizing<[u8; XWING_SEED_LEN]>, PqfileError> {
    // Error messages deliberately never include `line`.
    let checked = CheckedHrpstring::new::<AgeBech32>(line)
        .map_err(|_| invalid("invalid age identity: bad Bech32 encoding or checksum"))?;
    if checked.hrp().to_lowercase() != IDENTITY_HRP.to_ascii_lowercase() {
        return Err(invalid("invalid age identity: wrong prefix"));
    }
    let mut seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
    let mut n = 0usize;
    for b in checked.byte_iter() {
        if n == XWING_SEED_LEN {
            return Err(invalid("invalid age identity: wrong length"));
        }
        seed[n] = b;
        n += 1;
    }
    if n != XWING_SEED_LEN {
        return Err(invalid("invalid age identity: wrong length"));
    }
    let mut canonical = Zeroizing::new(String::with_capacity(128));
    write_identity(&mut canonical, &seed)?;
    if !canonical.eq_ignore_ascii_case(line) {
        return Err(invalid("invalid age identity: non-canonical encoding"));
    }
    Ok(seed)
}

/// Imports an age post-quantum identity as a pqfile X-Wing key pair.
///
/// `text` is either a bare `AGE-SECRET-KEY-PQ-1…` string or the contents of
/// an age identity file (as written by `age-keygen -pq`): blank lines and
/// `#` comments are skipped, and exactly one post-quantum identity must be
/// present. Classic X25519 identities in the same file are ignored. With a
/// `passphrase`, the private key PEM is passphrase-protected exactly as
/// `keygen --xwing --passphrase` would write it.
///
/// Returns `(public key PEM, private key PEM)`. The result is the same key:
/// files encrypted to the age recipient's X-Wing public key in pqfile open
/// with either tool's copy of the identity.
pub fn import_identity(
    text: &str,
    passphrase: Option<&str>,
) -> Result<(String, Zeroizing<String>), PqfileError> {
    if text.len() > MAX_IDENTITY_FILE_LEN {
        return Err(invalid("age identity file is too large"));
    }
    let trimmed = text.trim_start();
    if trimmed.starts_with("age-encryption.org/") || trimmed.starts_with("-----BEGIN AGE") {
        return Err(invalid(
            "this age identity file is itself encrypted; decrypt it with `age -d` first",
        ));
    }
    let mut found: Option<Zeroizing<[u8; XWING_SEED_LEN]>> = None;
    let mut saw_other = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if starts_with_ignore_case(line, IDENTITY_HRP) {
            if found.is_some() {
                return Err(invalid(
                    "the file holds more than one age post-quantum identity; import them one at a time",
                ));
            }
            found = Some(decode_identity(line)?);
        } else if starts_with_ignore_case(line, CLASSIC_IDENTITY_PREFIX)
            || starts_with_ignore_case(line, PLUGIN_IDENTITY_PREFIX)
        {
            saw_other = true;
        } else {
            return Err(invalid("unrecognised line in age identity file"));
        }
    }
    let seed = found.ok_or_else(|| {
        if saw_other {
            invalid(
                "no age post-quantum identity found: only AGE-SECRET-KEY-PQ-1… keys can be \
                 imported (classic X25519 and plugin identities are not post-quantum)",
            )
        } else {
            invalid("no age identity found")
        }
    })?;
    let (pub_pem, priv_pem) = crate::keygen::xwing_pems_from_seed(&seed, passphrase)?;
    Ok((pub_pem, Zeroizing::new(priv_pem)))
}

/// Exports a pqfile X-Wing private key as an age identity file.
///
/// The output is in `age-keygen` format and can be passed to `age -d -i` or
/// `rage -d -i` as is:
///
/// ```text
/// # created by pqfile from an X-Wing key
/// # public key: age1pq1…
/// AGE-SECRET-KEY-PQ-1…
/// ```
///
/// The identity is written **unencrypted**, as age identity files are; protect
/// it with `age -p` if it needs a passphrase. `passphrase` unlocks the source
/// key if it is passphrase-protected. Hardware-backed keys can't be exported:
/// their private key never leaves the OS credential store.
pub fn export_identity(
    priv_pem: &str,
    passphrase: Option<&str>,
) -> Result<Zeroizing<String>, PqfileError> {
    let seed = xwing_seed_from_pem(priv_pem, passphrase)?;
    let recipient = encode_recipient(&crate::xwing::ek_bytes_from_seed(seed.as_slice())?)?;
    let mut out = Zeroizing::new(String::with_capacity(IDENTITY_FILE_CAPACITY));
    let before = out.capacity();
    out.push_str("# created by pqfile from an X-Wing key\n# public key: ");
    out.push_str(&recipient);
    out.push('\n');
    write_identity(&mut out, &seed)?;
    out.push('\n');
    debug_assert_eq!(out.capacity(), before, "identity file buffer reallocated");
    Ok(out)
}

fn xwing_seed_from_pem(
    priv_pem: &str,
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; XWING_SEED_LEN]>, PqfileError> {
    let parsed =
        crate::secret_pem::parse(priv_pem).map_err(|e| PqfileError::InvalidPem(e.to_string()))?;
    match parsed.tag() {
        t if t == PRIV_TAG_XWING => {
            let body = parsed.contents();
            if body.len() != XWING_SEED_LEN {
                return Err(PqfileError::InvalidKeyLength {
                    expected: XWING_SEED_LEN,
                    got: body.len(),
                });
            }
            let mut seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
            seed.copy_from_slice(body);
            Ok(seed)
        }
        t if t == PRIV_ENC_TAG_XWING => {
            let pp = passphrase.ok_or(PqfileError::PassphraseRequired)?;
            crate::passphrase::decrypt_xwing_seed(parsed.contents(), pp)
        }
        t if crate::hardware::is_hardware_tag(t) => Err(invalid(
            "hardware-backed keys can't be exported: the private key never leaves the OS \
             credential store",
        )),
        _ => Err(invalid(
            "only X-Wing private keys can be exported to age (create one with \
             `pqfile keygen --xwing`)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{keygen_bytes, keygen_bytes_xwing};

    /// The identity/recipient pair from age 0.13's own test suite
    /// (`age/src/native/pq.rs`, MIT OR Apache-2.0), stored one per line.
    const AGE_VECTOR: &str = include_str!("../../tests/data/age_pq_vector.txt");

    fn age_vector() -> (&'static str, &'static str) {
        let mut lines = AGE_VECTOR
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        (lines.next().unwrap(), lines.next().unwrap())
    }

    #[test]
    fn matches_age_reference_vector() {
        let (identity, recipient) = age_vector();
        let (pub_pem, priv_pem) = import_identity(identity, None).unwrap();
        assert_eq!(pem_to_recipient(&pub_pem).unwrap(), recipient);
        // The public key derived by pqfile from the seed equals age's.
        assert_eq!(recipient_to_pem(recipient).unwrap(), pub_pem);
        // And exporting gives back the very same identity string.
        let file = export_identity(&priv_pem, None).unwrap();
        assert!(file.lines().any(|l| l == identity));
        assert!(file.contains(&format!("# public key: {recipient}")));
    }

    #[test]
    fn roundtrip_plain_and_passphrase() {
        let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
        let file = export_identity(&priv_pem, None).unwrap();
        let (pub2, priv2) = import_identity(&file, None).unwrap();
        assert_eq!(pub2, pub_pem);
        assert_eq!(priv2.as_str(), priv_pem);

        let (pub_pem, enc_pem) = keygen_bytes_xwing(Some("pw")).unwrap();
        assert!(matches!(
            export_identity(&enc_pem, None),
            Err(PqfileError::PassphraseRequired)
        ));
        let file = export_identity(&enc_pem, Some("pw")).unwrap();
        let (pub2, priv2) = import_identity(&file, Some("pw2")).unwrap();
        assert_eq!(pub2, pub_pem);
        assert!(priv2.contains("X-WING ENCRYPTED PRIVATE KEY"));
    }

    #[test]
    fn recipient_accepts_uppercase_rejects_mixed_case() {
        let (_, recipient) = age_vector();
        assert!(recipient_to_pem(&recipient.to_ascii_uppercase()).is_ok());
        let mut mixed = recipient.to_owned();
        mixed.replace_range(0..1, "A");
        assert!(recipient_to_pem(&mixed).is_err());
    }

    #[test]
    fn rejects_corrupted_strings() {
        let (identity, recipient) = age_vector();
        // Flip one data character in each.
        let flip = |s: &str, i: usize| {
            let mut b = s.as_bytes().to_vec();
            b[i] = if b[i] == b'q' || b[i] == b'Q' {
                b'p'
            } else {
                b'q'
            };
            if s.chars().any(|c| c.is_ascii_uppercase()) {
                b[i] = b[i].to_ascii_uppercase();
            }
            String::from_utf8(b).unwrap()
        };
        assert!(recipient_to_pem(&flip(recipient, 40)).is_err());
        assert!(import_identity(&flip(identity, 30), None).is_err());
        // Truncated.
        assert!(recipient_to_pem(&recipient[..recipient.len() - 1]).is_err());
        assert!(import_identity(&identity[..identity.len() - 1], None).is_err());
    }

    #[test]
    fn rejects_non_canonical_padding() {
        // 32 bytes = 256 bits = 52 five-bit groups with 4 padding bits. Set a
        // padding bit and re-checksum: the checksum is valid but the string
        // is not the canonical encoding of any seed.
        use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
        let hrp = Hrp::parse(IDENTITY_HRP).unwrap();
        let mut fes: Vec<Fe32> = [7u8; 32].iter().copied().bytes_to_fes().collect();
        let last = fes.len() - 1;
        fes[last] = Fe32::try_from(fes[last].to_u8() | 1).unwrap();
        let s: String = fes
            .into_iter()
            .with_checksum::<AgeBech32>(&hrp)
            .chars()
            .collect::<String>()
            .to_ascii_uppercase();
        let err = import_identity(&s, None).unwrap_err();
        assert!(err.to_string().contains("non-canonical"), "{err}");
    }

    #[test]
    fn rejects_wrong_hrp_and_length() {
        let (_, recipient) = age_vector();
        // A pqf1 string, a classic age1 recipient, and a Bech32m string are
        // all rejected.
        let (pub768, _) = keygen_bytes(768, None).unwrap();
        let pqf = crate::recipient_string::encode_pubkey(&pub768).unwrap();
        assert!(recipient_to_pem(&pqf).is_err());
        assert!(
            recipient_to_pem("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
                .is_err()
        );
        // Right prefix, wrong length.
        let hrp = Hrp::parse(RECIPIENT_HRP).unwrap();
        let short = bech32::encode_lower::<AgeBech32>(hrp, &[1u8; 32]).unwrap();
        assert!(matches!(
            recipient_to_pem(&short),
            Err(PqfileError::InvalidKeyLength { .. })
        ));
        let id_hrp = Hrp::parse(IDENTITY_HRP).unwrap();
        let long = bech32::encode_upper::<AgeBech32>(id_hrp, &[1u8; 33]).unwrap();
        assert!(import_identity(&long, None).is_err());
        assert!(recipient.starts_with(RECIPIENT_PREFIX));
    }

    #[test]
    fn identity_file_handling() {
        let (identity, _) = age_vector();
        // Comments, blank lines and a classic identity are tolerated.
        let file = format!(
            "# created: 2026-12-07\n\nAGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX\n{identity}\n"
        );
        assert!(import_identity(&file, None).is_ok());
        // Two PQ identities are refused.
        let two = format!("{identity}\n{identity}\n");
        assert!(import_identity(&two, None).is_err());
        // Only classic: a clear error.
        let err = import_identity(
            "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX",
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not post-quantum"), "{err}");
        // An age-encrypted identity file.
        assert!(import_identity("age-encryption.org/v1\n-> scrypt ...", None).is_err());
        // Garbage.
        assert!(import_identity("hello", None).is_err());
        assert!(import_identity("", None).is_err());
    }

    #[test]
    fn errors_never_echo_the_secret() {
        let (identity, _) = age_vector();
        let mut bad = identity.to_owned();
        bad.push('Q');
        let err = import_identity(&bad, None).unwrap_err().to_string();
        assert!(!err.contains(&identity[20..40]), "{err}");
    }

    #[test]
    fn only_xwing_keys_convert() {
        let (pub768, priv768) = keygen_bytes(768, None).unwrap();
        assert!(pem_to_recipient(&pub768).is_err());
        assert!(export_identity(&priv768, None).is_err());
    }

    #[test]
    fn detection_helpers() {
        let (identity, recipient) = age_vector();
        assert!(is_age_recipient(recipient));
        assert!(is_age_recipient(&recipient.to_ascii_uppercase()));
        assert!(!is_age_recipient(
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
        ));
        assert!(!is_age_recipient("pqf1abc"));
        assert!(is_age_identity(&format!("# x\n{identity}\n")));
        assert!(is_age_identity("AGE-SECRET-KEY-1GFPYYSJZ"));
        assert!(is_age_identity(
            "age-encryption.org/v1
"
        ));
        assert!(!is_age_identity("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(!is_age_identity(""));
    }

    #[test]
    fn encrypt_to_age_recipient_decrypt_with_imported_identity() {
        let (identity, recipient) = age_vector();
        let pub_pem = crate::recipient_string::decode_pubkey(recipient).unwrap();
        let (_, priv_pem) = import_identity(identity, None).unwrap();
        let plaintext = b"hello from age land";
        let ct = crate::encrypt::encrypt_bytes(&pub_pem, plaintext).unwrap();
        let pt = crate::decrypt::decrypt_bytes(&priv_pem, &ct, None).unwrap();
        assert_eq!(pt.as_slice(), plaintext);
    }
}
