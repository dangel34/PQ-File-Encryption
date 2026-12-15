# pqfile (Python bindings)

Python bindings for [`pqfile`](https://github.com/dangel34/PQ-File-Encryption), a
quantum-resistant file encryption library: ML-KEM (512/768/1024) and hybrid
X25519+ML-KEM-768 key encapsulation with ChaCha20-Poly1305 authenticated
encryption. Built with [PyO3](https://pyo3.rs) and packaged with
[maturin](https://www.maturin.rs); the crypto itself lives entirely in the
`pqfile` Rust crate, not in this binding layer.

## Install

```sh
pip install pqfile
```

Published on [PyPI](https://pypi.org/project/pqfile/) with prebuilt wheels for
Windows, macOS (x86_64 and arm64), and Linux (manylinux) - no Rust toolchain
needed to install it. Each platform ships one abi3 wheel that works on every
CPython from 3.9 up.

To build from source instead (e.g. to work on the bindings themselves):

```sh
pip install maturin
cd pqfile-python
maturin develop --release
```

## Quick start

```python
import pqfile

# Generate a key pair
pub_pem, priv_pem = pqfile.keygen()  # level=768 by default; also 512, 1024

# Encrypt / decrypt in memory
ciphertext = pqfile.encrypt_bytes(pub_pem, b"hello, post-quantum world")
plaintext = pqfile.decrypt_bytes(priv_pem, ciphertext)
assert plaintext == b"hello, post-quantum world"

# Encrypt / decrypt files directly (streams; flat memory use regardless of size)
pqfile.encrypt_file(pub_pem, "report.pdf", "report.pdf.pqf")
pqfile.decrypt_file(priv_pem, "report.pdf.pqf", "report.pdf")
```

A passphrase-protected private key:

```python
pub_pem, priv_pem = pqfile.keygen(passphrase="correct horse battery staple")
plaintext = pqfile.decrypt_bytes(priv_pem, ciphertext, passphrase="correct horse battery staple")
```

X-Wing, ML-KEM-768 + X25519 (defense in depth against a future ML-KEM break):

```python
pub_pem, priv_pem = pqfile.keygen_xwing()
```

`keygen_hybrid()` still makes the older X25519 + ML-KEM-768 hybrid keys. Prefer
X-Wing for new keys: it is the standards-track construction (the same KEM as
age's `age1pq1` recipients).

Use and make age post-quantum keys (`age-keygen -pq`). They are X-Wing keys, so
the conversion keeps the same key:

```python
pub_pem, priv_pem = pqfile.import_age_identity(open("identity.txt").read())
identity_file = pqfile.export_age_identity(priv_pem)   # unencrypted, age-keygen format
recipient = pqfile.age_recipient(pub_pem)              # "age1pq1..."
ciphertext = pqfile.encrypt_bytes(pqfile.age_recipient_to_pem(recipient), b"hi")
```

## Errors

All failures raise `pqfile.PqfileError`, a subclass of `Exception`, with a
human-readable message and the stable numeric error code from
[`docs/ERROR_CODES.md`](../docs/ERROR_CODES.md) appended, e.g.
`decryption failure: authentication tag mismatch (code 7)`.

## Scope

This wraps `pqfile::encrypt`/`pqfile::decrypt`'s single-recipient streaming
path only (`keygen`/`encrypt_bytes`/`decrypt_bytes`/`encrypt_file`/`decrypt_file`).
Multi-recipient encryption, signing/`signcrypt`, Shamir sharing, certificates,
and the other CLI features are not yet exposed here - see
`docs/ROADMAP.md`, "Python, Node.js, and mobile bindings", for status.

## Compatibility

Produces and reads the same `.pqf` v3/v5 wire format as the `pqfile` CLI and
GUI (see `docs/FORMAT.md`), so files are interchangeable in both directions.

## CI and publishing

`ci.yml`'s `bindings-python` job builds this crate and runs the pytest suite
on every push/PR. `publish-python.yml` builds wheels for Linux (manylinux,
via `PyO3/maturin-action`'s bundled Docker image)/Windows/macOS (x86_64 and
aarch64) plus an sdist, and publishes them to PyPI on a GitHub Release being
published, via PyPI Trusted Publishing (OIDC) - no stored token anywhere.
First ran for real with the `v4.3.3` release (2026-07-24) and published
successfully. Also has a `workflow_dispatch` trigger (with a required `tag`
input) so an already-published release can be published manually if needed -
added after that first run hit a `startup_failure` (GitHub disables a
newly-added workflow file until a maintainer enables it in the Actions tab,
and a `startup_failure` run can't be retried any other way).
