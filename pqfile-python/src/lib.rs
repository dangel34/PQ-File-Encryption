//! PyO3 bindings for the `pqfile` crate. Thin wrappers only - all crypto lives
//! in the `pqfile` Rust crate; see `../pqfile/src` for the implementation and
//! `docs/FORMAT.md` for the on-disk format this reads and writes.
//!
//! The pure-Python package in `python/pqfile/` re-exports this native module
//! (built as `_pqfile`) with a friendlier surface (pathlib support, docstrings).

use std::fs::File;
use std::io::{BufReader, Cursor};

use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use zeroize::Zeroizing;

use pqfile::atomic_output::AtomicFileWriter;

// Secret hygiene at the Python boundary: passphrases are moved into
// `Zeroizing` as soon as PyO3 hands them over, and generated private keys and
// decrypted plaintext are copied into Python objects with `PyString::new` /
// `PyBytes::new` before the Rust copy is wiped. Returning a `String` or
// `Vec<u8>` directly would make PyO3 copy it and then free the Rust copy
// unzeroized. (What Python does with its own copy is outside our control.)

/// Hands a generated key pair to Python, wiping the Rust copy of the private key.
fn key_pair_to_py(py: Python<'_>, pair: (String, String)) -> (String, Bound<'_, PyString>) {
    let (public_key, private_key) = pair;
    let private_key = Zeroizing::new(private_key);
    (public_key, PyString::new(py, &private_key))
}

/// Converts a `pqfile::PqfileError` into a Python exception, preserving the
/// human-readable message. The stable numeric code from `PqfileError::code()`
/// (documented in `docs/ERROR_CODES.md`) is appended so scripts can match on
/// it without parsing the message text.
fn map_err(e: pqfile::PqfileError) -> PyErr {
    let code = e.code();
    PqfileError::new_err(format!("{e} (code {code})"))
}

pyo3::create_exception!(
    _pqfile,
    PqfileError,
    PyException,
    "Raised for all pqfile encryption/decryption/key errors."
);

/// Generates an ML-KEM key pair. `level` must be 512, 768, or 1024.
/// Returns `(public_key_pem, private_key_pem)`. If `passphrase` is given, the
/// private key PEM is Argon2id + AES-256-GCM encrypted.
#[pyfunction]
#[pyo3(signature = (level=768, passphrase=None))]
fn keygen<'py>(
    py: Python<'py>,
    level: u16,
    passphrase: Option<String>,
) -> PyResult<(String, Bound<'py, PyString>)> {
    let passphrase = passphrase.map(Zeroizing::new);
    let pair = py
        .detach(|| pqfile::keygen::keygen_bytes(level, passphrase.as_deref().map(|p| p.as_str())))
        .map_err(map_err)?;
    Ok(key_pair_to_py(py, pair))
}

/// Generates a hybrid X25519 + ML-KEM-768 key pair. Returns
/// `(public_key_pem, private_key_pem)`.
#[pyfunction]
#[pyo3(signature = (passphrase=None))]
fn keygen_hybrid<'py>(
    py: Python<'py>,
    passphrase: Option<String>,
) -> PyResult<(String, Bound<'py, PyString>)> {
    let passphrase = passphrase.map(Zeroizing::new);
    let pair = py
        .detach(|| {
            pqfile::keygen::keygen_bytes_hybrid_768(passphrase.as_deref().map(|p| p.as_str()))
        })
        .map_err(map_err)?;
    Ok(key_pair_to_py(py, pair))
}

/// Generates an X-Wing (ML-KEM-768 + X25519) key pair, returning
/// `(public_key_pem, private_key_pem)`. Prefer this over `keygen_hybrid`
/// for new keys that want a classical fallback.
#[pyfunction]
#[pyo3(signature = (passphrase=None))]
fn keygen_xwing<'py>(
    py: Python<'py>,
    passphrase: Option<String>,
) -> PyResult<(String, Bound<'py, PyString>)> {
    let passphrase = passphrase.map(Zeroizing::new);
    let pair = py
        .detach(|| pqfile::keygen::keygen_bytes_xwing(passphrase.as_deref().map(|p| p.as_str())))
        .map_err(map_err)?;
    Ok(key_pair_to_py(py, pair))
}

/// Imports an age post-quantum identity (`AGE-SECRET-KEY-PQ-1…`, or the
/// contents of an age identity file) as the identical X-Wing key pair,
/// returning `(public_key_pem, private_key_pem)`. With `passphrase`, the
/// private key PEM is passphrase-protected.
#[pyfunction]
#[pyo3(signature = (identity, passphrase=None))]
fn import_age_identity<'py>(
    py: Python<'py>,
    identity: String,
    passphrase: Option<String>,
) -> PyResult<(String, Bound<'py, PyString>)> {
    let identity = Zeroizing::new(identity);
    let passphrase = passphrase.map(Zeroizing::new);
    let (public_key, private_key) = py
        .detach(|| {
            pqfile::age::import_identity(&identity, passphrase.as_deref().map(|p| p.as_str()))
        })
        .map_err(map_err)?;
    Ok((public_key, PyString::new(py, &private_key)))
}

/// Exports an X-Wing private key PEM as an age identity file (the
/// `age-keygen` format, usable with `age -d -i`). The result is an
/// unencrypted secret. `passphrase` unlocks a passphrase-protected key.
#[pyfunction]
#[pyo3(signature = (privkey_pem, passphrase=None))]
fn export_age_identity<'py>(
    py: Python<'py>,
    privkey_pem: String,
    passphrase: Option<String>,
) -> PyResult<Bound<'py, PyString>> {
    let privkey_pem = Zeroizing::new(privkey_pem);
    let passphrase = passphrase.map(Zeroizing::new);
    let identity = py
        .detach(|| {
            pqfile::age::export_identity(&privkey_pem, passphrase.as_deref().map(|p| p.as_str()))
        })
        .map_err(map_err)?;
    Ok(PyString::new(py, &identity))
}

/// Returns the age recipient (`age1pq1…`) for an X-Wing public key PEM.
#[pyfunction]
fn age_recipient(pubkey_pem: &str) -> PyResult<String> {
    pqfile::age::pem_to_recipient(pubkey_pem).map_err(map_err)
}

/// Converts an age recipient (`age1pq1…`) into an X-Wing public key PEM,
/// usable with `encrypt_bytes` / `encrypt_file`.
#[pyfunction]
fn age_recipient_to_pem(recipient: &str) -> PyResult<String> {
    pqfile::age::recipient_to_pem(recipient).map_err(map_err)
}

/// Encrypts `plaintext` to a `.pqf`-format byte string for the recipient
/// identified by `pubkey_pem`.
#[pyfunction]
fn encrypt_bytes(py: Python<'_>, pubkey_pem: &str, plaintext: &[u8]) -> PyResult<Vec<u8>> {
    py.detach(|| {
        let mut output = Vec::new();
        pqfile::encrypt::encrypt_stream(
            pubkey_pem,
            plaintext.len() as u64,
            pqfile::CHUNK_SIZE,
            &mut Cursor::new(plaintext),
            &mut output,
        )?;
        Ok(output)
    })
    .map_err(map_err)
}

/// Decrypts a `.pqf`-format byte string produced by [`encrypt_bytes`] (or the
/// pqfile CLI/GUI) using the matching private key.
#[pyfunction]
#[pyo3(signature = (privkey_pem, ciphertext, passphrase=None))]
fn decrypt_bytes<'py>(
    py: Python<'py>,
    privkey_pem: &str,
    ciphertext: &[u8],
    passphrase: Option<String>,
) -> PyResult<Bound<'py, PyBytes>> {
    let passphrase = passphrase.map(Zeroizing::new);
    let output = py
        .detach(|| {
            // Pre-sized so the buffer never reallocates (freeing an unzeroized
            // copy) for uncompressed files, whose plaintext is never longer
            // than the ciphertext. Wiped on drop, including after a failure
            // part-way through.
            let mut output = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
            pqfile::decrypt::decrypt_stream(
                privkey_pem,
                &mut Cursor::new(ciphertext),
                &mut *output,
                passphrase.as_deref().map(|p| p.as_str()),
            )?;
            Ok(output)
        })
        .map_err(map_err)?;
    Ok(PyBytes::new(py, &output))
}

/// Encrypts the file at `input_path` to `output_path`, streaming so memory
/// use stays flat regardless of file size.
#[pyfunction]
fn encrypt_file(
    py: Python<'_>,
    pubkey_pem: &str,
    input_path: &str,
    output_path: &str,
) -> PyResult<()> {
    py.detach(|| {
        let input = File::open(input_path)?;
        let original_size = input.metadata()?.len();
        let mut reader = BufReader::new(input);
        let mut writer = AtomicFileWriter::new(output_path.as_ref())?;
        pqfile::encrypt::encrypt_stream(
            pubkey_pem,
            original_size,
            pqfile::CHUNK_SIZE,
            &mut reader,
            &mut writer,
        )?;
        writer.commit()?;
        Ok(())
    })
    .map_err(map_err)
}

/// Decrypts the file at `input_path` to `output_path`, streaming so memory
/// use stays flat regardless of file size.
#[pyfunction]
#[pyo3(signature = (privkey_pem, input_path, output_path, passphrase=None))]
fn decrypt_file(
    py: Python<'_>,
    privkey_pem: &str,
    input_path: &str,
    output_path: &str,
    passphrase: Option<String>,
) -> PyResult<()> {
    let passphrase = passphrase.map(Zeroizing::new);
    py.detach(|| {
        let mut reader = BufReader::new(File::open(input_path)?);
        let mut writer = AtomicFileWriter::new(output_path.as_ref())?;
        pqfile::decrypt::decrypt_stream(
            privkey_pem,
            &mut reader,
            &mut writer,
            passphrase.as_deref().map(|p| p.as_str()),
        )?;
        writer.commit()?;
        Ok(())
    })
    .map_err(map_err)
}

#[pymodule]
fn _pqfile(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("PqfileError", m.py().get_type::<PqfileError>())?;
    m.add_function(wrap_pyfunction!(keygen, m)?)?;
    m.add_function(wrap_pyfunction!(keygen_hybrid, m)?)?;
    m.add_function(wrap_pyfunction!(keygen_xwing, m)?)?;
    m.add_function(wrap_pyfunction!(import_age_identity, m)?)?;
    m.add_function(wrap_pyfunction!(export_age_identity, m)?)?;
    m.add_function(wrap_pyfunction!(age_recipient, m)?)?;
    m.add_function(wrap_pyfunction!(age_recipient_to_pem, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_file, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_file, m)?)?;
    Ok(())
}
