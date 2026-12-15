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

use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[cfg(feature = "wipe-on-free")]
mod wipe_alloc;

// Wipes every heap block on free, which is what closes the return-value gap
// described below (see `wipe_alloc.rs`).
#[cfg(feature = "wipe-on-free")]
#[global_allocator]
static GLOBAL: wipe_alloc::WipeOnFree = wipe_alloc::WipeOnFree;

// Secret hygiene: passphrases, private-key PEMs and plaintext arguments are
// moved into `Zeroizing` on entry, and decryption output is wiped if it fails
// part-way. Return values leave Rust through uniffi buffers that are freed
// (or copied and then freed) outside our code; with the default
// `wipe-on-free` feature, the global allocator above wipes those blocks when
// they are freed. Copies the Kotlin/Swift side makes are out of reach: a
// returned `String` can't be wiped there, a `ByteArray`/`Data` can be
// overwritten by the app.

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
    Ok(pqfile::simple::encrypt_bytes(&pubkey_pem, &plaintext)?)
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
    // Never reallocates for uncompressed files and is wiped if decryption
    // fails part-way (see pqfile::simple::decrypt_bytes). On success the Vec
    // is handed to uniffi (see the note above).
    let mut output = pqfile::simple::decrypt_bytes(
        &privkey_pem,
        &ciphertext,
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
    Ok(pqfile::simple::encrypt_file(
        &pubkey_pem,
        input_path.as_ref(),
        output_path.as_ref(),
    )?)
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
    Ok(pqfile::simple::decrypt_file(
        &privkey_pem,
        input_path.as_ref(),
        output_path.as_ref(),
        passphrase.as_deref().map(|p| p.as_str()),
    )?)
}
