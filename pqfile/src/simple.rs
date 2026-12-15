//! One-call helpers for the common cases: encrypt or decrypt a byte buffer
//! or a file for a single recipient.
//!
//! These are the operations the language bindings (`pqfile-python`,
//! `pqfile-node`, `pqfile-mobile`) expose, kept here so the bindings stay
//! thin wrappers that differ only in how they hand values across their FFI
//! boundary. They are feature-free and compile on every target the library
//! does (on `wasm32-unknown-unknown` the file helpers simply fail with an
//! I/O error, as `std::fs` does there).
//!
//! All of them use the default chunk size ([`crate::CHUNK_SIZE`]) and write
//! the same format as [`crate::encrypt::encrypt_stream`] /
//! [`crate::decrypt::decrypt_stream`].

use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::Path;

use zeroize::Zeroizing;

use crate::atomic_output::AtomicFileWriter;
use crate::error::PqfileError;

/// Encrypts `plaintext` to a `.pqf` byte vector for the recipient public key
/// `pubkey_pem` (any KEM variant pqfile supports).
#[must_use = "encryption result must be used"]
pub fn encrypt_bytes(pubkey_pem: &str, plaintext: &[u8]) -> Result<Vec<u8>, PqfileError> {
    let mut output = Vec::new();
    crate::encrypt::encrypt_stream(
        pubkey_pem,
        plaintext.len() as u64,
        crate::CHUNK_SIZE,
        &mut Cursor::new(plaintext),
        &mut output,
    )?;
    Ok(output)
}

/// Decrypts a `.pqf` byte slice with the private key `privkey_pem`
/// (`passphrase` unlocks an encrypted key).
///
/// The plaintext is returned in a `Zeroizing` buffer that is wiped on drop.
/// The buffer is pre-sized to the ciphertext length, so for uncompressed
/// files (whose plaintext is never longer than the ciphertext) it never
/// reallocates and leaves no unwiped copy behind; if decryption fails part
/// way, whatever was written is wiped too.
#[must_use = "decryption result must be used"]
pub fn decrypt_bytes(
    privkey_pem: &str,
    ciphertext: &[u8],
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, PqfileError> {
    let mut output = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    crate::decrypt::decrypt_stream(
        privkey_pem,
        &mut Cursor::new(ciphertext),
        &mut *output,
        passphrase,
    )?;
    Ok(output)
}

/// Encrypts the file at `input_path` to `output_path`, streaming so memory
/// use stays flat regardless of file size.
///
/// The output is written atomically ([`AtomicFileWriter`]): a sibling
/// temporary file is renamed over `output_path` only after encryption
/// succeeds, so a failure never leaves a partial or clobbered output.
#[must_use = "encryption result must be used"]
pub fn encrypt_file(
    pubkey_pem: &str,
    input_path: &Path,
    output_path: &Path,
) -> Result<(), PqfileError> {
    let input = File::open(input_path)?;
    let original_size = input.metadata()?.len();
    let mut reader = BufReader::new(input);
    let mut writer = AtomicFileWriter::new(output_path)?;
    crate::encrypt::encrypt_stream(
        pubkey_pem,
        original_size,
        crate::CHUNK_SIZE,
        &mut reader,
        &mut writer,
    )?;
    writer.commit()?;
    Ok(())
}

/// Decrypts the `.pqf` file at `input_path` to `output_path`, streaming so
/// memory use stays flat regardless of file size.
///
/// Written atomically like [`encrypt_file`]: `output_path` only appears (or
/// is replaced) once the whole file has authenticated, so a tampered or
/// truncated input never leaves partial plaintext at the destination.
#[must_use = "decryption result must be used"]
pub fn decrypt_file(
    privkey_pem: &str,
    input_path: &Path,
    output_path: &Path,
    passphrase: Option<&str>,
) -> Result<(), PqfileError> {
    let mut reader = BufReader::new(File::open(input_path)?);
    let mut writer = AtomicFileWriter::new(output_path)?;
    crate::decrypt::decrypt_stream(privkey_pem, &mut reader, &mut writer, passphrase)?;
    writer.commit()?;
    Ok(())
}

/// The message the bindings surface for an error: its `Display` text with
/// the stable numeric code from [`PqfileError::code`] (documented in
/// `docs/ERROR_CODES.md`) appended as `"<message> (code <n>)"`, so
/// scripts can match on the code without parsing the text.
pub fn error_message(e: &PqfileError) -> String {
    format!("{e} (code {})", e.code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_roundtrip_and_error_message() {
        let (pk, sk) = crate::keygen::keygen_bytes(512, None).unwrap();
        let ct = encrypt_bytes(&pk, b"simple").unwrap();
        assert_eq!(decrypt_bytes(&sk, &ct, None).unwrap().as_slice(), b"simple");

        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let e = decrypt_bytes(&sk, &bad, None).unwrap_err();
        assert_eq!(
            error_message(&e),
            format!("{e} (code {})", e.code()),
            "message format the bindings rely on"
        );
    }

    #[test]
    fn file_roundtrip_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let (pk, sk) = crate::keygen::keygen_bytes(768, Some("pw")).unwrap();
        let input = dir.path().join("in.txt");
        let enc = dir.path().join("in.txt.pqf");
        let out = dir.path().join("out.txt");
        std::fs::write(&input, b"file contents").unwrap();
        encrypt_file(&pk, &input, &enc).unwrap();
        decrypt_file(&sk, &enc, &out, Some("pw")).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"file contents");

        // A failed decrypt leaves no output (and no temp file) behind.
        let missing = dir.path().join("never.txt");
        assert!(matches!(
            decrypt_file(&sk, &enc, &missing, Some("wrong")),
            Err(PqfileError::WrongPassphrase)
        ));
        assert!(!missing.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
        assert!(encrypt_file(&pk, &dir.path().join("absent"), &missing).is_err());
    }
}
