//! Reading and writing `.age` files (age v1 format) with X-Wing keys
//! (`age-files` feature).
//!
//! This is a thin adapter over the official `age` crate (imported as `rage`
//! so it can't be confused with this module): the age header, the
//! `mlkem768x25519` HPKE recipient stanzas, the header MAC, the STREAM
//! payload and ASCII armor are all age's own code. pqfile only supplies the
//! keys, converted as in [`crate::age`]:
//!
//! - **Encrypting** goes to one or more X-Wing public keys (from a PEM file, a
//!   `pqf1…` string or an `age1pq1…` recipient).
//! - **Decrypting** uses an X-Wing private key, passphrase-protected or not.
//!
//! Only post-quantum recipients are supported, both ways. age's classic
//! X25519 recipients and passphrase (scrypt) files are outside this module:
//! the `age` crate is built without its `legacy` feature, so that code is not
//! even compiled in. Per the age spec, an age file encrypted to a
//! post-quantum recipient can't also be encrypted to a classic one, so
//! nothing is lost for files written here.
//!
//! As with pqfile's own streaming decryption, plaintext is written as each
//! authenticated chunk is decrypted, so a caller must discard the output if
//! decryption returns an error (the CLI writes through an atomic temporary
//! file that is deleted on failure). Truncation is detected at the end.

use std::io::{self, BufReader, Read, Write};

use rage::armor::{ArmoredReader, ArmoredWriter, Format};
use zeroize::Zeroizing;

use crate::error::PqfileError;

/// The age stanza tag for X-Wing recipients.
pub(super) const PQ_STANZA_TAG: &str = "mlkem768x25519";

pub use super::is_age_file;

fn invalid_input(msg: &str) -> PqfileError {
    PqfileError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned()))
}

/// Maps an I/O error from age's stream reader: a failed chunk tag is
/// `InvalidData`, a missing final chunk is `UnexpectedEof`.
pub(super) fn map_io(e: io::Error) -> PqfileError {
    match e.kind() {
        io::ErrorKind::InvalidData => PqfileError::DecryptionFailure,
        io::ErrorKind::UnexpectedEof => PqfileError::Truncated,
        _ => PqfileError::Io(e),
    }
}

fn map_decrypt_err(e: rage::DecryptError) -> PqfileError {
    use rage::DecryptError as E;
    match e {
        E::DecryptionFailed | E::InvalidMac | E::KeyDecryptionFailed => {
            PqfileError::DecryptionFailure
        }
        E::NoMatchingKeys => invalid_input("this age file is not encrypted to the given key"),
        E::InvalidHeader => PqfileError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid age header",
        )),
        E::UnknownFormat => PqfileError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown age format version (written by a newer age?)",
        )),
        E::Io(e) => map_io(e),
        _ => invalid_input("unsupported age file"),
    }
}

/// Encrypts `input` to an age file for the given X-Wing public key PEMs,
/// writing it to `output`. With `armor`, the output is ASCII-armored
/// (`-----BEGIN AGE ENCRYPTED FILE-----`). Returns the number of plaintext
/// bytes encrypted.
///
/// Any key that isn't an X-Wing key is refused with an error before anything
/// is written.
pub fn encrypt<R: Read, W: Write>(
    recipient_pems: &[&str],
    input: &mut R,
    output: &mut W,
    armor: bool,
) -> Result<u64, PqfileError> {
    if recipient_pems.is_empty() {
        return Err(PqfileError::NoRecipients);
    }
    if recipient_pems.len() > crate::format::MAX_RECIPIENTS {
        return Err(invalid_input("too many recipients for one age file"));
    }
    let recipients = recipient_pems
        .iter()
        .map(|pem| {
            super::pem_to_recipient(pem)?
                .parse::<rage::pq::Recipient>()
                .map_err(|e| PqfileError::InvalidPem(format!("age rejected the recipient: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let encryptor =
        rage::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn rage::Recipient))
            .map_err(|e| PqfileError::InvalidPem(format!("age refused the recipients: {e}")))?;
    let format = if armor {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let armored = ArmoredWriter::wrap_output(output, format)?;
    let mut writer = encryptor.wrap_output(armored)?;
    let n = io::copy(input, &mut writer)?;
    writer.finish()?.finish()?;
    Ok(n)
}

/// Decrypts an age file (binary or ASCII-armored) from `input` with an
/// X-Wing private key PEM, writing the plaintext to `output`. `passphrase`
/// unlocks a passphrase-protected key. Returns the number of plaintext bytes.
///
/// On error, `output` may already hold some plaintext and must be discarded.
pub fn decrypt<R: Read, W: Write>(
    privkey_pem: &str,
    passphrase: Option<&str>,
    input: R,
    output: &mut W,
) -> Result<u64, PqfileError> {
    let identity = identity_from_pem(privkey_pem, passphrase)?;
    let decryptor = rage::Decryptor::new_buffered(ArmoredReader::new(BufReader::new(input)))
        .map_err(map_decrypt_err)?;
    if decryptor.is_scrypt() {
        return Err(invalid_input(
            "this age file is encrypted with a passphrase, which pqfile doesn't read; use `age -d`",
        ));
    }
    if decryptor.has_recipient_stanza_tag(PQ_STANZA_TAG) == Some(false) {
        return Err(invalid_input(
            "this age file has no post-quantum (age1pq1) recipient; pqfile only reads age files \
             encrypted to X-Wing keys",
        ));
    }
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn rage::Identity))
        .map_err(map_decrypt_err)?;
    io::copy(&mut reader, output).map_err(map_io)
}

/// Builds age's identity type from a pqfile X-Wing private key, through the
/// identity string (the only constructor age offers), in a zeroizing buffer.
fn identity_from_pem(
    privkey_pem: &str,
    passphrase: Option<&str>,
) -> Result<rage::pq::Identity, PqfileError> {
    let seed = super::xwing_seed_from_pem(privkey_pem, passphrase)?;
    let mut s = Zeroizing::new(String::with_capacity(128));
    super::write_identity(&mut s, &seed)?;
    s.parse::<rage::pq::Identity>()
        .map_err(|_| PqfileError::InvalidPem("age rejected the identity".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{keygen_bytes, keygen_bytes_xwing};
    use rage::secrecy::ExposeSecret;

    fn roundtrip(armor: bool) {
        let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
        let msg = vec![0x5au8; 200_000]; // several 64 KiB STREAM chunks
        let mut ct = Vec::new();
        assert_eq!(
            encrypt(&[&pub_pem], &mut msg.as_slice(), &mut ct, armor).unwrap(),
            msg.len() as u64
        );
        assert!(is_age_file(&ct));
        let mut pt = Vec::new();
        decrypt(&priv_pem, None, ct.as_slice(), &mut pt).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn roundtrip_binary_and_armored() {
        roundtrip(false);
        roundtrip(true);
    }

    #[test]
    fn interoperates_with_age_itself() {
        // age encrypts, pqfile decrypts with the imported identity.
        let id = rage::pq::Identity::generate();
        let (_, priv_pem) =
            crate::age::import_identity(id.to_string().expose_secret(), None).unwrap();
        let ct = rage::encrypt(&id.to_public(), b"from age").unwrap();
        let mut pt = Vec::new();
        decrypt(&priv_pem, None, ct.as_slice(), &mut pt).unwrap();
        assert_eq!(pt, b"from age");

        // pqfile encrypts, age decrypts with the exported identity.
        let (pub_pem, priv_pem) = keygen_bytes_xwing(Some("pw")).unwrap();
        let mut ct = Vec::new();
        encrypt(&[&pub_pem], &mut &b"from pqfile"[..], &mut ct, false).unwrap();
        let file = crate::age::export_identity(&priv_pem, Some("pw")).unwrap();
        let line = file
            .lines()
            .find(|l| l.starts_with("AGE-SECRET-KEY-PQ-"))
            .unwrap();
        let aid: rage::pq::Identity = line.parse().unwrap();
        assert_eq!(rage::decrypt(&aid, &ct).unwrap(), b"from pqfile");
    }

    #[test]
    fn multiple_recipients_and_passphrase_key() {
        let (pub_a, priv_a) = keygen_bytes_xwing(None).unwrap();
        let (pub_b, priv_b) = keygen_bytes_xwing(Some("pw")).unwrap();
        let mut ct = Vec::new();
        encrypt(&[&pub_a, &pub_b], &mut &b"both"[..], &mut ct, false).unwrap();
        for (k, pp) in [(&priv_a, None), (&priv_b, Some("pw"))] {
            let mut pt = Vec::new();
            decrypt(k, pp, ct.as_slice(), &mut pt).unwrap();
            assert_eq!(pt, b"both");
        }
        assert!(matches!(
            decrypt(&priv_b, None, ct.as_slice(), &mut Vec::new()),
            Err(PqfileError::PassphraseRequired)
        ));
    }

    #[test]
    fn wrong_key_tamper_and_truncation() {
        let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
        let (_, other) = keygen_bytes_xwing(None).unwrap();
        let mut ct = Vec::new();
        encrypt(&[&pub_pem], &mut &[7u8; 1000][..], &mut ct, false).unwrap();

        let err = decrypt(&other, None, ct.as_slice(), &mut Vec::new()).unwrap_err();
        assert!(
            err.to_string().contains("not encrypted to the given key"),
            "{err}"
        );

        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(matches!(
            decrypt(&priv_pem, None, bad.as_slice(), &mut Vec::new()),
            Err(PqfileError::DecryptionFailure)
        ));

        let cut = &ct[..ct.len() - 20];
        assert!(decrypt(&priv_pem, None, cut, &mut Vec::new()).is_err());
    }

    #[test]
    fn refuses_non_xwing_and_empty_recipients() {
        let (pub768, priv768) = keygen_bytes(768, None).unwrap();
        assert!(encrypt(&[&pub768], &mut &b"x"[..], &mut Vec::new(), false).is_err());
        assert!(matches!(
            encrypt(&[], &mut &b"x"[..], &mut Vec::new(), false),
            Err(PqfileError::NoRecipients)
        ));
        let (pub_pem, _) = keygen_bytes_xwing(None).unwrap();
        let mut ct = Vec::new();
        encrypt(&[&pub_pem], &mut &b"x"[..], &mut ct, false).unwrap();
        assert!(decrypt(&priv768, None, ct.as_slice(), &mut Vec::new()).is_err());
    }

    #[test]
    fn refuses_classic_and_passphrase_age_files() {
        // Syntactically valid age v1 headers (the MAC isn't checked before
        // the stanza checks), built by hand because this build of the age
        // crate can't write classic or scrypt files.
        let b43 = "A".repeat(42) + "A"; // 43 base64 chars = 32 bytes
        let b22 = "A".repeat(22); // 16 bytes
        let nonce = [0u8; 16];
        let (_, priv_pem) = keygen_bytes_xwing(None).unwrap();

        let mut x25519 = format!(
            "age-encryption.org/v1
-> X25519 {b43}
{b43}
--- {b43}
"
        )
        .into_bytes();
        x25519.extend_from_slice(&nonce);
        let err = decrypt(&priv_pem, None, x25519.as_slice(), &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("no post-quantum"), "{err}");

        let mut scrypt = format!(
            "age-encryption.org/v1
-> scrypt {b22} 18
{b43}
--- {b43}
"
        )
        .into_bytes();
        scrypt.extend_from_slice(&nonce);
        let err = decrypt(&priv_pem, None, scrypt.as_slice(), &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("passphrase"), "{err}");
    }

    #[test]
    fn detects_age_files() {
        assert!(is_age_file(b"age-encryption.org/v1\n-> mlkem768x25519"));
        assert!(is_age_file(b"\n  -----BEGIN AGE ENCRYPTED FILE-----\n"));
        assert!(!is_age_file(b"PQFL\x0a"));
        assert!(!is_age_file(b""));
    }
}
