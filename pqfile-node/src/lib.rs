//! napi-rs bindings for the `pqfile` crate. Thin wrappers only - all crypto
//! lives in the `pqfile` Rust crate; see `../pqfile/src` for the
//! implementation and `docs/FORMAT.md` for the on-disk format this reads and
//! writes.
//!
//! Every operation runs as a napi-rs [`Task`] on libuv's worker thread pool
//! (`AsyncTask`), resolving a JS `Promise`, rather than running synchronously
//! on the calling thread. Argon2id key derivation and ML-KEM operations are
//! CPU-heavy enough that running them inline would block Node's single-threaded
//! event loop for the duration - fine for a one-off CLI-style script, but a
//! correctness problem for anything serving concurrent requests.

#![deny(clippy::all)]

use std::fs::File;
use std::io::{BufReader, Cursor};

use napi::bindgen_prelude::*;
use napi_derive::napi;

use pqfile::atomic_output::AtomicFileWriter;
use zeroize::Zeroizing;

/// Converts a `pqfile::PqfileError` into a `napi::Error`, preserving the
/// human-readable message. The stable numeric code from `PqfileError::code()`
/// (documented in `docs/ERROR_CODES.md`) is appended so scripts can match on
/// it without parsing the message text.
fn map_err(e: pqfile::PqfileError) -> Error {
    let code = e.code();
    Error::new(Status::GenericFailure, format!("{e} (code {code})"))
}

/// Runs a task body, turning a Rust panic into a rejected `Promise`.
///
/// napi-rs runs `Task::compute` from an `extern "C"` libuv callback with no
/// unwind guard, so a panic anywhere below it (for example while parsing
/// attacker-supplied ciphertext) would abort the whole Node process instead
/// of failing one call. PyO3 and uniffi already catch panics at their FFI
/// boundary; this gives the Node binding the same behaviour.
fn guarded<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        Err(Error::new(
            Status::GenericFailure,
            "internal error: pqfile panicked (this is a bug; please report it)",
        ))
    })
}

/// A generated ML-KEM (or hybrid X25519+ML-KEM) key pair, PEM-encoded.
// Declared for the generated TypeScript definitions. At runtime keygen
// resolves through `SecretKeyPair`, which builds the same object.
#[napi(object)]
pub struct KeyPair {
    pub public_key: String,
    pub private_key: String,
}

/// Secret hygiene at the JS boundary.
///
/// Values napi-rs converts by move (`String`, `Vec<u8>`/`Buffer`) end up
/// freed by Rust or by the JS garbage collector without being zeroized. These
/// two output types instead copy the secret into memory owned by JS during
/// conversion, then drop their own `Zeroizing` copy, so no plaintext or
/// private-key bytes are left behind in freed Rust memory. (What JS does with
/// its copy is outside this crate's control.)
///
/// They implement `ToNapiValue` by hand because the copy needs the `Env`,
/// which napi-rs only provides at conversion time.
pub struct SecretKeyPair {
    public_key: String,
    private_key: Zeroizing<String>,
}

impl From<(String, String)> for SecretKeyPair {
    fn from((public_key, private_key): (String, String)) -> Self {
        SecretKeyPair {
            public_key,
            private_key: Zeroizing::new(private_key),
        }
    }
}

impl TypeName for SecretKeyPair {
    fn type_name() -> &'static str {
        "KeyPair"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for SecretKeyPair {
    unsafe fn to_napi_value(env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(env);
        let mut obj = Object::new(&env)?;
        // Same property names `#[napi(object)] KeyPair` produces.
        obj.set("publicKey", val.public_key.as_str())?;
        obj.set("privateKey", val.private_key.as_str())?;
        // SAFETY: `env` is the live environment napi-rs passed in, and `obj`
        // was created in it just above.
        unsafe { Object::to_napi_value(env.raw(), obj) }
        // `val.private_key` is zeroized when `val` drops here.
    }
}

/// Decrypted plaintext, handed to JS as a fresh `Buffer` copy.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl TypeName for SecretBytes {
    fn type_name() -> &'static str {
        "Buffer"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for SecretBytes {
    unsafe fn to_napi_value(env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(env);
        let buf = BufferSlice::copy_from(&env, val.0.as_slice())?;
        // SAFETY: as above; `buf` was created in this live environment.
        unsafe { <&BufferSlice>::to_napi_value(env.raw(), &buf) }
        // `val.0` is zeroized when `val` drops here.
    }
}

pub struct KeygenTask {
    level: u16,
    passphrase: Option<Zeroizing<String>>,
}

impl Task for KeygenTask {
    type Output = SecretKeyPair;
    type JsValue = SecretKeyPair;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqfile::keygen::keygen_bytes(self.level, self.passphrase.as_deref().map(|p| p.as_str()))
                .map(SecretKeyPair::from)
                .map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Generates an ML-KEM key pair. `level` must be 512, 768, or 1024 (default 768).
/// If `passphrase` is given, the private key PEM is Argon2id + AES-256-GCM encrypted.
#[napi(ts_return_type = "Promise<KeyPair>")]
pub fn keygen(level: Option<u32>, passphrase: Option<String>) -> AsyncTask<KeygenTask> {
    AsyncTask::new(KeygenTask {
        level: level.unwrap_or(768) as u16,
        passphrase: passphrase.map(Zeroizing::new),
    })
}

pub struct KeygenHybridTask {
    passphrase: Option<Zeroizing<String>>,
}

impl Task for KeygenHybridTask {
    type Output = SecretKeyPair;
    type JsValue = SecretKeyPair;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqfile::keygen::keygen_bytes_hybrid_768(self.passphrase.as_deref().map(|p| p.as_str()))
                .map(SecretKeyPair::from)
                .map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Generates a hybrid X25519 + ML-KEM-768 key pair.
#[napi(ts_return_type = "Promise<KeyPair>")]
pub fn keygen_hybrid(passphrase: Option<String>) -> AsyncTask<KeygenHybridTask> {
    AsyncTask::new(KeygenHybridTask {
        passphrase: passphrase.map(Zeroizing::new),
    })
}

pub struct KeygenXwingTask {
    passphrase: Option<Zeroizing<String>>,
}

impl Task for KeygenXwingTask {
    type Output = SecretKeyPair;
    type JsValue = SecretKeyPair;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqfile::keygen::keygen_bytes_xwing(self.passphrase.as_deref().map(|p| p.as_str()))
                .map(SecretKeyPair::from)
                .map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Generates an X-Wing (ML-KEM-768 + X25519) key pair. Prefer this over
/// `keygenHybrid` for new keys that want a classical fallback.
#[napi(ts_return_type = "Promise<KeyPair>")]
pub fn keygen_xwing(passphrase: Option<String>) -> AsyncTask<KeygenXwingTask> {
    AsyncTask::new(KeygenXwingTask {
        passphrase: passphrase.map(Zeroizing::new),
    })
}

/// A secret string (an age identity), handed to JS as a fresh string copy.
pub struct SecretString(Zeroizing<String>);

impl TypeName for SecretString {
    fn type_name() -> &'static str {
        "String"
    }

    fn value_type() -> ValueType {
        ValueType::String
    }
}

impl ToNapiValue for SecretString {
    unsafe fn to_napi_value(env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        // `napi_create_string_utf8` copies the bytes into a JS string.
        // SAFETY: `env` is the live environment napi-rs passed in.
        unsafe { <&str>::to_napi_value(env, val.0.as_str()) }
        // `val.0` is zeroized when `val` drops here.
    }
}

pub struct ImportAgeIdentityTask {
    identity: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
}

impl Task for ImportAgeIdentityTask {
    type Output = SecretKeyPair;
    type JsValue = SecretKeyPair;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqfile::age::import_identity(
                &self.identity,
                self.passphrase.as_deref().map(|p| p.as_str()),
            )
            .map(|(public_key, private_key)| SecretKeyPair {
                public_key,
                private_key,
            })
            .map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Imports an age post-quantum identity (`AGE-SECRET-KEY-PQ-1…`, or the
/// contents of an age identity file) as the identical X-Wing key pair. With
/// `passphrase`, the private key PEM is passphrase-protected.
#[napi(ts_return_type = "Promise<KeyPair>")]
pub fn import_age_identity(
    identity: String,
    passphrase: Option<String>,
) -> AsyncTask<ImportAgeIdentityTask> {
    AsyncTask::new(ImportAgeIdentityTask {
        identity: Zeroizing::new(identity),
        passphrase: passphrase.map(Zeroizing::new),
    })
}

pub struct ExportAgeIdentityTask {
    private_key: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
}

impl Task for ExportAgeIdentityTask {
    type Output = SecretString;
    type JsValue = SecretString;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqfile::age::export_identity(
                &self.private_key,
                self.passphrase.as_deref().map(|p| p.as_str()),
            )
            .map(SecretString)
            .map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Exports an X-Wing private key PEM as an age identity file (the
/// `age-keygen` format, usable with `age -d -i`). The result is an
/// unencrypted secret. `passphrase` unlocks a passphrase-protected key.
#[napi(ts_return_type = "Promise<string>")]
pub fn export_age_identity(
    private_key: String,
    passphrase: Option<String>,
) -> AsyncTask<ExportAgeIdentityTask> {
    AsyncTask::new(ExportAgeIdentityTask {
        private_key: Zeroizing::new(private_key),
        passphrase: passphrase.map(Zeroizing::new),
    })
}

/// Returns the age recipient (`age1pq1…`) for an X-Wing public key PEM.
#[napi]
pub fn age_recipient(public_key: String) -> Result<String> {
    guarded(|| pqfile::age::pem_to_recipient(&public_key).map_err(map_err))
}

/// Converts an age recipient (`age1pq1…`) into an X-Wing public key PEM,
/// usable with `encryptBytes` / `encryptFile`.
#[napi]
pub fn age_recipient_to_pem(recipient: String) -> Result<String> {
    guarded(|| pqfile::age::recipient_to_pem(&recipient).map_err(map_err))
}

pub struct EncryptBytesTask {
    pubkey_pem: String,
    // The task runs on a libuv worker thread, so it needs its own copy of the
    // JS buffer; that copy is plaintext, so it is wiped on drop.
    plaintext: Zeroizing<Vec<u8>>,
}

impl Task for EncryptBytesTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            // Ciphertext is not secret, so a plain Vec is fine here.
            let mut output = Vec::new();
            pqfile::encrypt::encrypt_stream(
                &self.pubkey_pem,
                self.plaintext.len() as u64,
                pqfile::CHUNK_SIZE,
                &mut Cursor::new(self.plaintext.as_slice()),
                &mut output,
            )
            .map_err(map_err)?;
            Ok(output)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(Buffer::from(output))
    }
}

/// Encrypts `plaintext` to a `.pqf`-format buffer for the recipient identified
/// by `pubkey_pem`.
#[napi(ts_return_type = "Promise<Buffer>")]
pub fn encrypt_bytes(pubkey_pem: String, plaintext: Buffer) -> AsyncTask<EncryptBytesTask> {
    AsyncTask::new(EncryptBytesTask {
        pubkey_pem,
        plaintext: Zeroizing::new(plaintext.to_vec()),
    })
}

pub struct DecryptBytesTask {
    privkey_pem: Zeroizing<String>,
    ciphertext: Vec<u8>,
    passphrase: Option<Zeroizing<String>>,
}

impl Task for DecryptBytesTask {
    type Output = SecretBytes;
    type JsValue = SecretBytes;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            // Pre-sized so the buffer never reallocates (which would free an
            // unzeroized copy of the plaintext) for uncompressed files, whose
            // plaintext is never longer than the ciphertext. On failure the
            // partly-decrypted output is wiped when it drops.
            let mut output = Zeroizing::new(Vec::with_capacity(self.ciphertext.len()));
            pqfile::decrypt::decrypt_stream(
                &self.privkey_pem,
                &mut Cursor::new(&self.ciphertext),
                &mut *output,
                self.passphrase.as_deref().map(|p| p.as_str()),
            )
            .map_err(map_err)?;
            Ok(SecretBytes(output))
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Decrypts a `.pqf`-format buffer produced by [`encrypt_bytes`] (or the
/// pqfile CLI/GUI) using the matching private key.
#[napi(ts_return_type = "Promise<Buffer>")]
pub fn decrypt_bytes(
    privkey_pem: String,
    ciphertext: Buffer,
    passphrase: Option<String>,
) -> AsyncTask<DecryptBytesTask> {
    AsyncTask::new(DecryptBytesTask {
        privkey_pem: Zeroizing::new(privkey_pem),
        ciphertext: ciphertext.to_vec(),
        passphrase: passphrase.map(Zeroizing::new),
    })
}

pub struct EncryptFileTask {
    pubkey_pem: String,
    input_path: String,
    output_path: String,
}

impl Task for EncryptFileTask {
    type Output = ();
    type JsValue = ();

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            let run = || -> std::result::Result<(), pqfile::PqfileError> {
                let input = File::open(&self.input_path)?;
                let original_size = input.metadata()?.len();
                let mut reader = BufReader::new(input);
                let mut writer = AtomicFileWriter::new(self.output_path.as_ref())?;
                pqfile::encrypt::encrypt_stream(
                    &self.pubkey_pem,
                    original_size,
                    pqfile::CHUNK_SIZE,
                    &mut reader,
                    &mut writer,
                )?;
                writer.commit()?;
                Ok(())
            };
            run().map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Encrypts the file at `input_path` to `output_path`, streaming so memory
/// use stays flat regardless of file size.
#[napi(ts_return_type = "Promise<void>")]
pub fn encrypt_file(
    pubkey_pem: String,
    input_path: String,
    output_path: String,
) -> AsyncTask<EncryptFileTask> {
    AsyncTask::new(EncryptFileTask {
        pubkey_pem,
        input_path,
        output_path,
    })
}

pub struct DecryptFileTask {
    privkey_pem: Zeroizing<String>,
    input_path: String,
    output_path: String,
    passphrase: Option<Zeroizing<String>>,
}

impl Task for DecryptFileTask {
    type Output = ();
    type JsValue = ();

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            let run = || -> std::result::Result<(), pqfile::PqfileError> {
                let mut reader = BufReader::new(File::open(&self.input_path)?);
                let mut writer = AtomicFileWriter::new(self.output_path.as_ref())?;
                pqfile::decrypt::decrypt_stream(
                    &self.privkey_pem,
                    &mut reader,
                    &mut writer,
                    self.passphrase.as_deref().map(|p| p.as_str()),
                )?;
                writer.commit()?;
                Ok(())
            };
            run().map_err(map_err)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

/// Decrypts the `.pqf` file at `input_path` to `output_path`, streaming so
/// memory use stays flat regardless of file size.
#[napi(ts_return_type = "Promise<void>")]
pub fn decrypt_file(
    privkey_pem: String,
    input_path: String,
    output_path: String,
    passphrase: Option<String>,
) -> AsyncTask<DecryptFileTask> {
    AsyncTask::new(DecryptFileTask {
        privkey_pem: Zeroizing::new(privkey_pem),
        input_path,
        output_path,
        passphrase: passphrase.map(Zeroizing::new),
    })
}
