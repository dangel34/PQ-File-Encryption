//! uniffi-rs bindings for the `pqfile` crate, generating Kotlin (Android) and
//! Swift (iOS) bindings from this single Rust interface definition. Thin
//! wrappers only - all crypto lives in the `pqfile` Rust crate; see
//! `../pqfile/src` for the implementation and `docs/FORMAT.md` for the
//! on-disk format this reads and writes.
//!
//! Unlike the Python and Node.js bindings, these calls are synchronous: there
//! is no single native async runtime shared by both Kotlin coroutines and
//! Swift's `async`/`await`, so callers are expected to invoke these from a
//! background thread/coroutine themselves (`Dispatch.global()` /
//! `withContext(Dispatchers.IO)`), same as any other blocking native call on
//! either platform.

use std::fs::File;
use std::io::{BufReader, Cursor};

use pqfile::atomic_output::AtomicFileWriter;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

// Secret hygiene: passphrases, private-key PEMs and plaintext arguments are
// moved into `Zeroizing` on entry, and decryption output is wiped if it fails
// part-way. Return values are a known gap: uniffi copies a returned `String` /
// `Vec<u8>` into its own buffer and then frees ours unzeroized, and that can
// only be closed with custom uniffi types. The Python and Node bindings do
// wipe their copies of returned secrets.

/// A generated ML-KEM (or hybrid X25519+ML-KEM) key pair, PEM-encoded.
#[derive(uniffi::Record)]
pub struct KeyPair {
    pub public_key: String,
    pub private_key: String,
}

impl From<(String, String)> for KeyPair {
    fn from((public_key, private_key): (String, String)) -> Self {
        KeyPair {
            public_key,
            private_key,
        }
    }
}

/// Raised for all pqfile encryption/decryption/key errors. `code` is the
/// stable numeric code from `PqfileError::code()`, documented in
/// `docs/ERROR_CODES.md`.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PqfileMobileError {
    #[error("{message} (code {code})")]
    Failed { message: String, code: u32 },
}

impl From<pqfile::PqfileError> for PqfileMobileError {
    fn from(e: pqfile::PqfileError) -> Self {
        PqfileMobileError::Failed {
            code: e.code(),
            message: e.to_string(),
        }
    }
}

/// Generates an ML-KEM key pair. `level` must be 512, 768, or 1024.
/// If `passphrase` is given, the private key PEM is Argon2id + AES-256-GCM encrypted.
#[uniffi::export]
pub fn keygen(level: u16, passphrase: Option<String>) -> Result<KeyPair, PqfileMobileError> {
    let passphrase = passphrase.map(Zeroizing::new);
    Ok(pqfile::keygen::keygen_bytes(level, passphrase.as_deref().map(|p| p.as_str()))?.into())
}

/// Generates a hybrid X25519 + ML-KEM-768 key pair.
#[uniffi::export]
pub fn keygen_hybrid(passphrase: Option<String>) -> Result<KeyPair, PqfileMobileError> {
    let passphrase = passphrase.map(Zeroizing::new);
    Ok(pqfile::keygen::keygen_bytes_hybrid_768(passphrase.as_deref().map(|p| p.as_str()))?.into())
}

/// Generates an X-Wing (ML-KEM-768 + X25519) key pair. Prefer this over
/// `keygen_hybrid` for new keys that want a classical fallback.
#[uniffi::export]
pub fn keygen_xwing(passphrase: Option<String>) -> Result<KeyPair, PqfileMobileError> {
    let passphrase = passphrase.map(Zeroizing::new);
    Ok(pqfile::keygen::keygen_bytes_xwing(passphrase.as_deref().map(|p| p.as_str()))?.into())
}

/// Imports an age post-quantum identity (`AGE-SECRET-KEY-PQ-1…`, or the
/// contents of an age identity file) as the identical X-Wing key pair. With
/// `passphrase`, the private key PEM is passphrase-protected.
#[uniffi::export]
pub fn import_age_identity(
    identity: String,
    passphrase: Option<String>,
) -> Result<KeyPair, PqfileMobileError> {
    let identity = Zeroizing::new(identity);
    let passphrase = passphrase.map(Zeroizing::new);
    let (public_key, mut private_key) =
        pqfile::age::import_identity(&identity, passphrase.as_deref().map(|p| p.as_str()))?;
    // Handed to uniffi as a plain String (see the note at the top).
    Ok(KeyPair {
        public_key,
        private_key: std::mem::take(&mut *private_key),
    })
}

/// Exports an X-Wing private key PEM as an age identity file (the
/// `age-keygen` format, usable with `age -d -i`). The result is an
/// unencrypted secret. `passphrase` unlocks a passphrase-protected key.
#[uniffi::export]
pub fn export_age_identity(
    privkey_pem: String,
    passphrase: Option<String>,
) -> Result<String, PqfileMobileError> {
    let privkey_pem = Zeroizing::new(privkey_pem);
    let passphrase = passphrase.map(Zeroizing::new);
    let mut identity =
        pqfile::age::export_identity(&privkey_pem, passphrase.as_deref().map(|p| p.as_str()))?;
    Ok(std::mem::take(&mut *identity))
}

/// Returns the age recipient (`age1pq1…`) for an X-Wing public key PEM.
#[uniffi::export]
pub fn age_recipient(pubkey_pem: String) -> Result<String, PqfileMobileError> {
    Ok(pqfile::age::pem_to_recipient(&pubkey_pem)?)
}

/// Converts an age recipient (`age1pq1…`) into an X-Wing public key PEM,
/// usable with `encrypt_bytes` / `encrypt_file`.
#[uniffi::export]
pub fn age_recipient_to_pem(recipient: String) -> Result<String, PqfileMobileError> {
    Ok(pqfile::age::recipient_to_pem(&recipient)?)
}

/// Encrypts `plaintext` to a `.pqf`-format byte array for the recipient
/// identified by `pubkey_pem`.
#[uniffi::export]
pub fn encrypt_bytes(pubkey_pem: String, plaintext: Vec<u8>) -> Result<Vec<u8>, PqfileMobileError> {
    let plaintext = Zeroizing::new(plaintext);
    let mut output = Vec::new();
    pqfile::encrypt::encrypt_stream(
        &pubkey_pem,
        plaintext.len() as u64,
        pqfile::CHUNK_SIZE,
        &mut Cursor::new(plaintext.as_slice()),
        &mut output,
    )?;
    Ok(output)
}

/// Decrypts a `.pqf`-format byte array produced by [`encrypt_bytes`] (or the
/// pqfile CLI/GUI) using the matching private key.
#[uniffi::export]
pub fn decrypt_bytes(
    privkey_pem: String,
    ciphertext: Vec<u8>,
    passphrase: Option<String>,
) -> Result<Vec<u8>, PqfileMobileError> {
    let privkey_pem = Zeroizing::new(privkey_pem);
    let passphrase = passphrase.map(Zeroizing::new);
    // Pre-sized so it never reallocates for uncompressed files (plaintext is
    // never longer than the ciphertext), and wiped if decryption fails
    // part-way. On success the Vec is handed to uniffi (see the note above).
    let mut output = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    pqfile::decrypt::decrypt_stream(
        &privkey_pem,
        &mut Cursor::new(ciphertext),
        &mut *output,
        passphrase.as_deref().map(|p| p.as_str()),
    )?;
    Ok(std::mem::take(&mut *output))
}

/// Encrypts the file at `input_path` to `output_path`, streaming so memory
/// use stays flat regardless of file size.
#[uniffi::export]
pub fn encrypt_file(
    pubkey_pem: String,
    input_path: String,
    output_path: String,
) -> Result<(), PqfileMobileError> {
    let input = File::open(input_path).map_err(pqfile::PqfileError::from)?;
    let original_size = input.metadata().map_err(pqfile::PqfileError::from)?.len();
    let mut reader = BufReader::new(input);
    let mut writer =
        AtomicFileWriter::new(output_path.as_ref()).map_err(pqfile::PqfileError::from)?;
    pqfile::encrypt::encrypt_stream(
        &pubkey_pem,
        original_size,
        pqfile::CHUNK_SIZE,
        &mut reader,
        &mut writer,
    )?;
    writer.commit().map_err(pqfile::PqfileError::from)?;
    Ok(())
}

/// Decrypts the `.pqf` file at `input_path` to `output_path`, streaming so
/// memory use stays flat regardless of file size.
#[uniffi::export]
pub fn decrypt_file(
    privkey_pem: String,
    input_path: String,
    output_path: String,
    passphrase: Option<String>,
) -> Result<(), PqfileMobileError> {
    let privkey_pem = Zeroizing::new(privkey_pem);
    let passphrase = passphrase.map(Zeroizing::new);
    let mut reader = BufReader::new(File::open(input_path).map_err(pqfile::PqfileError::from)?);
    let mut writer =
        AtomicFileWriter::new(output_path.as_ref()).map_err(pqfile::PqfileError::from)?;
    pqfile::decrypt::decrypt_stream(
        &privkey_pem,
        &mut reader,
        &mut writer,
        passphrase.as_deref().map(|p| p.as_str()),
    )?;
    writer.commit().map_err(pqfile::PqfileError::from)?;
    Ok(())
}
