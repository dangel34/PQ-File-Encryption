# pqfile API Stability Policy

This document defines the stability guarantee for the `pqfile` Rust library crate,
effective from version **4.0.0**.

---

## Stability guarantee

For any item listed in the **Stable surface** section below, we commit to the
following across all **4.x** minor releases:

- **No removals.** A public function, type, constant, or trait that exists in
  4.0.0 will not be removed before 5.0.0.
- **No renames.** Public items will not be renamed without a deprecation period
  followed by a major version bump.
- **No signature breaks.** Function parameters will not be reordered, removed, or
  have their types changed in a backward-incompatible way.
- **Additive changes only.** New items may be added to modules at any time. New
  variants may be added to `#[non_exhaustive]` enums without a major version bump.

A **5.0.0** (major) release is required before any breaking change to the stable
surface.

---

## Stable surface

### Core modules

| Module | What is stable |
|--------|----------------|
| `pqfile::encrypt` | `encrypt_bytes`, `encrypt_stream`, `encrypt_stream_multi`, `encrypt_stream_multi_anon`, `encrypt_stream_multi_anon_padded`, `encrypt_stream_compressed`, `encrypt_stream_parallel`, `encrypt_stream_pipelined`, `encrypt_stream_passphrase_with_factor` (the 8 older `encrypt_stream_passphrase[_keyfile|_fido2|_webauthn_prf][_with_params]` variants are deprecated since 4.6.0 and removed in 5.0), `encrypt_stream_stealth`, `encrypt_mmap` (native only) |
| `pqfile::decrypt` | `decrypt_bytes`, `decrypt_stream`, `decrypt_stream_parallel`, `decrypt_stream_passphrase_with_factor` (the 8 older `decrypt_stream_passphrase[_keyfile|_fido2|_webauthn_prf][_with_limits]` variants are deprecated since 4.6.0 and removed in 5.0), `decrypt_stream_stealth` |
| `pqfile::sign` | `sign_keygen`, `sign_keygen_bytes`, `sign_keygen_hardware`, `sign_keygen_hardware_bytes`, `sign_bytes`, `sign_file`, `verify_bytes`, `verify_file`, `encode_sig_pem`, `decode_sig_pem`, `default_sig_path`, `SignKeygenResult` |
| `pqfile::signcrypt` | `signcrypt`, `signcrypt_bytes`, `signdecrypt` |
| `pqfile::keygen` | `keygen`, `keygen_bytes`, `keygen_bytes_hybrid_768`, `keygen_hardware`, `keygen_bytes_hardware`, `keygen_bytes_hardware_hybrid`, `is_encrypted_key`, `is_hardware_key`, `fingerprint`, `fingerprint_pem` |
| `pqfile::keys` | `PqfPublicKey`, `PqfPrivateKey`, `PqfSigningKey`, `PqfVerifyingKey` and all their methods |
| `pqfile::inspect` | `inspect_stream`, `PqfHeaderInfo`, `RecipientInfo`, `PqfInfo`, `describe`, `describe_with_raw_version`, `HeaderField`, `FieldSeverity`, `FieldGroup`, `kem_variant_name` |
| `pqfile` (crate root) | `SecondFactor`, `KDF_DEFAULT_M_KIB`, `KDF_DEFAULT_T_COST`, `KDF_DEFAULT_P_COST` |
| `pqfile::simple` | `encrypt_bytes`, `decrypt_bytes`, `encrypt_file`, `decrypt_file`, `error_message` |
| `pqfile::reader` | `PqfReader`, `PqfInfo` |
| `pqfile::writer` | `PqfWriter` (including `checkpoint`, `committed_chunks`, `sync_data`, and the `PqfWriter<std::fs::File>::resume` constructor) |
| `pqfile::seek_decrypt` | `SeekableDecryptor` |
| `pqfile::resume` | `ResumeCheckpoint`, `ResumeHeaderInfo`, `read_stream_header_for_resume` |
| `pqfile::fec` *(feature = "fec")* | `generate_sidecar`, `FecRepairReader` |
| `pqfile::audit` *(feature = "audit")* | `AuditRecord`, `build_entry`, `verify_log` |
| `pqfile::repassphrase` | `repassphrase`, `repassphrase_file`, `RepassphraseResult` |
| `pqfile::hardware` | `HW_TAG_*` constants, `is_hardware_tag`, `default_backend_id` |
| `pqfile::hardware::stub` | `BACKEND_CREDENTIAL_STORE`, `BACKEND_PKCS11` |
| `pqfile::async_io` *(feature = "async")* | `encrypt_stream_async`, `decrypt_stream_async`, `AsyncPqfWriter` |
| `pqfile::tlock` *(feature = "tlock")* | `encrypt_stream_tlock`, `decrypt_stream_tlock`, `round_for_target_time`, `quicknet`, `TlockChain` |
| `pqfile::stego` *(feature = "stego")* | `bury`, `exhume`, `capacity` |
| `pqfile::archive` | `create`, `extract`, `list`, `create_from_memory`, `extract_to_memory`, `ArchiveEntry` |
| `pqfile::shamir` | `split_key`, `reconstruct_key`, `write_shares`, `SplitResult` |
| `pqfile::rekey` | `rekey_stream` |
| `pqfile::padding` | `padme_length`, `PadmeReader`, `TruncatingWriter` |
| `pqfile::add_recipient` | `add_recipient_stream`, `AddRecipientInfo` |
| `pqfile::revoke` | `revoke_key`, `check_not_revoked`, `revoked_path_for` |
| `pqfile::shred` | `shred_file` |
| `pqfile::cert` | `issue_cert`, `verify_cert`, `revoke_cert`, `verify_revocation_list`, `check_cert_not_revoked`, `check_cert_not_revoked_pem`, `is_certificate`, `is_revocation_list`, `cert_id`, `cert_id_hex`, `Certificate`, `RevokedEntry`, `RevocationList` |
| `pqfile::sealed_sender` | `identity_keygen`, `identity_keygen_bytes`, `is_identity_key_encrypted`, `seal`, `seal_bytes`, `unseal_bytes`, `IdentityKeygenResult` |
| `pqfile::recipient_string` | `encode_pubkey`, `decode_pubkey`, `is_recipient_string` |
| `pqfile::error` | `PqfileError` (all variants; new variants may be added in minor releases) |
| `pqfile::distrust` | `check`, `check_against`, `check_kem_variant`, `check_key_pem`, `kem_variant_algorithm_name`, `key_pem_algorithm_name`, `DistrustEntry`, `DISTRUSTED_ALGORITHMS` |
| `pqfile::atomic_output` | `AtomicFileWriter` (added 4.3.4; `tmp_path` and `write_atomic` added 4.6.0) |

### Format constants

All public constants in `pqfile::format` (version bytes, `VERSION_AUTH_BIT`, KEM variant IDs, size constants, `adaptive_chunk_size`) are stable. Their **numeric values** will not change. The helper functions `format::version_layout` and `format::is_header_authenticated` are also stable.

### Crate-level re-exports

The following items re-exported at the crate root are stable:

- `pqfile::PqfileError`
- `pqfile::CHUNK_SIZE`
- `pqfile::inspect_stream`, `pqfile::PqfHeaderInfo`, `pqfile::RecipientInfo`
- `pqfile::PqfPublicKey`, `pqfile::PqfPrivateKey`, `pqfile::PqfSigningKey`, `pqfile::PqfVerifyingKey`
- `pqfile::PqfReader`, `pqfile::PqfInfo`
- `pqfile::PqfWriter`

---

## Not covered by this guarantee

The following are **not** part of the stable surface and may change in minor releases:

- **Internal helpers** (`pub(crate)` items, items in `pqfile::passphrase`).
- **Struct field additions.** All public structs and enums are `#[non_exhaustive]`.
  Existing fields will not be removed or renamed, but new fields may be added.
  Always construct structs via constructors (functions), not struct literals, to
  remain forward-compatible.
- **`pqfile::format` internal structs** (`PqfHeader`, `PqfHeaderV4`, etc.). These
  are public for technical reasons but are not part of the high-level stable API.
- **Format file versions.** New `.pqf` format versions may be added (v9, v10, …)
  in minor releases. Old versions will continue to be readable.
- **Hardware backend details.** The `credential_store` module inside `hardware` is
  an implementation detail. Its specific behaviour (which OS store is used, what
  account naming scheme is applied) may change as platform support evolves.

---

## Versioning

The `pqfile` library crate uses [Semantic Versioning](https://semver.org/):

- **Patch** (4.0.x): bug fixes that do not change the public API or file format.
- **Minor** (4.x.0): additive changes (new functions, new error variants, new
  format versions for read and write). All existing code continues to compile.
- **Major** (x.0.0): any breaking change to the stable surface listed above, or
  removal of support for an existing file format version.

The `pqfile` library, `pqfile-cli`, and `pqfile-gui` all share the same version
sequence (4.x). A major version bump applies to all three simultaneously.

---

## Signature compatibility

Signatures made by pqfile before 4.5 (detached signatures, certificates,
revocation lists, signcrypted files and audit logs) used an empty FIPS 204/205
context string. From 4.5 every signature carries a context naming its purpose
(see `sign::SigDomain`), and old signatures are refused with
`PqfileError::SignatureFromOlderVersion` rather than accepted. This was a
deliberate security fix, made while pqfile had few users, and is the one
exception to the compatibility promises above: the API is unchanged, but
anything signed before 4.5 has to be signed again. Signing keys themselves are
unaffected.

---

## Encrypted key format compatibility

Keys encrypted with **pqfile < 4.0** (Argon2id p=1) are not loadable by the
standard decrypt path in 4.0+. Use `pqfile repassphrase --from-legacy` once to
migrate existing keys to p=4 before upgrading. After migration, all existing
`.pqf` files remain fully compatible.
