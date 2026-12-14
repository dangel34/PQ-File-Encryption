use std::io::{self, Cursor, Read, Write};

use sha3::{Digest, Sha3_256};

use crate::encrypt;
use crate::error::PqfileError;
use crate::format::CHUNK_SIZE;
use crate::reader::PqfReader;
use crate::sign::{self, SigDomain};

/// Payload layout inside the encrypted file:
///   [signature: sig_len bytes][plaintext: remaining bytes]
///
/// The signature length is fixed per algorithm (3309 bytes for ML-DSA-65,
/// 35664 bytes for SLH-DSA-SHAKE-192f) and is implied by the signing or
/// verifying key the caller supplies; no algorithm byte travels in the file.
///
/// The signature (domain [`SigDomain::Signcrypt`]) covers
/// `SHA3-256(recipient public key) || SHA3-256(plaintext)`: the plaintext
/// hash rather than the plaintext itself, to allow streaming without
/// buffering it before signing, and the recipient's key so the signature only
/// verifies for the person it was sent to. Without that, a recipient could
/// decrypt and re-encrypt the same signed payload to a third party, who would
/// see it as sent to them by the original sender ("surreptitious forwarding").
///
/// Sign `plaintext_reader` with `sk_pem`, then encrypt the combined payload
/// (signature ++ plaintext) to `pubkey_pem`.  Two-pass: first hashes the input
/// to sign it, then reads it again to prepend the signature and encrypt.
///
/// Because the signature is prepended inside the AEAD-authenticated ciphertext
/// it cannot be stripped after the fact.
#[must_use = "signcrypt result must be checked"]
pub fn signcrypt<R: Read + io::Seek>(
    sk_pem: &str,
    pubkey_pem: &str,
    input: &mut R,
    input_len: u64,
    writer: &mut dyn Write,
    chunk_size: usize,
    sign_passphrase: Option<&str>,
) -> Result<(), PqfileError> {
    // Pass 1: hash the plaintext
    let hash = hash_stream(input)?;

    // Sign the recipient-bound hash
    let sig_bytes = sign_for_recipient(sk_pem, pubkey_pem, &hash, sign_passphrase)?;
    let sig_len = sig_bytes.len() as u64;

    // Rewind for pass 2
    input
        .seek(io::SeekFrom::Start(0))
        .map_err(PqfileError::Io)?;

    // Build a combined reader: [sig || plaintext]
    let sig_cursor = Cursor::new(sig_bytes);
    let mut combined = sig_cursor.chain(input);

    let combined_size = sig_len + input_len;
    encrypt::encrypt_stream(pubkey_pem, combined_size, chunk_size, &mut combined, writer)
}

/// Decrypt a signcrypted file in memory and verify the sender's signature before
/// returning any data.
///
/// No plaintext bytes are accessible until ML-DSA sender verification succeeds.
/// Every byte is buffered internally; the caller receives data only when this
/// function returns `Ok(plaintext)`.
///
/// This is the recommended function for all callers. Use [`signdecrypt`] only
/// when the plaintext is too large to fit in memory and you accept the
/// write-before-verify risk documented on that function.
///
/// # Format limitation
///
/// This function uses `PqfReader` internally and therefore does not support v6
/// (compress-then-encrypt) files. Since `signcrypt` never produces v6 output this
/// is not a problem in practice.
#[must_use = "signdecrypt_bytes result must be checked; plaintext is only returned on Ok(())"]
pub fn signdecrypt_bytes<R: Read>(
    privkey_pem: &str,
    vk_pem: &str,
    reader: R,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, PqfileError> {
    let sig_len = sign::sig_len_for_vk(vk_pem)?;
    let mut pqf = PqfReader::new(reader, privkey_pem, passphrase)?;

    let mut sig_buf = vec![0u8; sig_len];
    pqf.read_exact(&mut sig_buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            PqfileError::InvalidSignature
        } else {
            PqfileError::Io(e)
        }
    })?;

    let recipient_key_hash = *pqf.recipient_key_hash();
    let (plaintext, hash) = read_all_hashing(&mut pqf)?;
    verify_sender(vk_pem, &recipient_key_hash, &hash, &sig_buf)?;
    Ok(plaintext)
}

/// Streaming variant of signdecrypt: decrypts to `writer` while streaming, then
/// verifies the sender's ML-DSA signature at the end.
///
/// **Prefer [`signdecrypt_bytes`] for most callers.** That variant buffers all
/// output internally and releases plaintext only after verification succeeds.
///
/// # Write-before-verify hazard
///
/// Plaintext is written to `writer` chunk by chunk before the ML-DSA sender
/// signature is checked. Each chunk is AEAD-authenticated (integrity guaranteed),
/// but sender identity is only confirmed when this function returns `Ok(())`.
///
/// Do NOT pass a `File`, a socket, or any writer whose output you cannot retract.
/// Pass a `Vec<u8>` and use the data only after `Ok(())`, or call
/// [`signdecrypt_bytes`] which enforces this automatically.
///
/// # Format limitation
///
/// This function uses `PqfReader` internally and therefore does not support v6
/// (compress-then-encrypt) files. Since `signcrypt` never produces v6 output this
/// is not a problem in practice.
#[must_use = "signdecrypt result must be checked; signature is verified only on Ok(())"]
pub fn signdecrypt<R: Read>(
    privkey_pem: &str,
    vk_pem: &str,
    reader: R,
    writer: &mut dyn Write,
    passphrase: Option<&str>,
) -> Result<(), PqfileError> {
    let sig_len = sign::sig_len_for_vk(vk_pem)?;
    let mut pqf = PqfReader::new(reader, privkey_pem, passphrase)?;

    let mut sig_buf = vec![0u8; sig_len];
    pqf.read_exact(&mut sig_buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            PqfileError::InvalidSignature
        } else {
            PqfileError::Io(e)
        }
    })?;

    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = pqf.read(&mut buf).map_err(PqfileError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).map_err(PqfileError::Io)?;
    }
    let hash = hasher.finalize();
    verify_sender(vk_pem, pqf.recipient_key_hash(), &hash, &sig_buf)
}

/// Sign `data` (in a single pass) with `sk_pem`, then encrypt the combined payload to `pubkey_pem`.
///
/// Unlike [`signcrypt`], this variant does not require `Seek` and can accept any byte slice.
#[must_use = "signcrypt_bytes result must be checked"]
pub fn signcrypt_bytes(
    sk_pem: &str,
    pubkey_pem: &str,
    data: &[u8],
    writer: &mut dyn Write,
    chunk_size: usize,
    sign_passphrase: Option<&str>,
) -> Result<(), PqfileError> {
    let hash = Sha3_256::digest(data).to_vec();
    let sig_bytes = sign_for_recipient(sk_pem, pubkey_pem, &hash, sign_passphrase)?;
    let sig_len = sig_bytes.len() as u64;
    let sig_cursor = std::io::Cursor::new(sig_bytes);
    let mut combined = sig_cursor.chain(data);
    let combined_size = sig_len + data.len() as u64;
    encrypt::encrypt_stream(pubkey_pem, combined_size, chunk_size, &mut combined, writer)
}

/// The bytes the sender signs: `SHA3-256(recipient public key) ||
/// SHA3-256(plaintext)`.
fn signed_message(recipient_key_hash: &[u8; 32], plaintext_hash: &[u8]) -> Vec<u8> {
    [recipient_key_hash.as_slice(), plaintext_hash].concat()
}

/// Signs `plaintext_hash` bound to the recipient key in `pubkey_pem`. The
/// hash is over the PEM's raw contents, the same bytes the decryptor derives
/// from the private key (see `PqfReader::recipient_key_hash`).
fn sign_for_recipient(
    sk_pem: &str,
    pubkey_pem: &str,
    plaintext_hash: &[u8],
    sign_passphrase: Option<&str>,
) -> Result<Vec<u8>, PqfileError> {
    let p = pem::parse(pubkey_pem).map_err(|e| PqfileError::InvalidPem(e.to_string()))?;
    let recipient_key_hash: [u8; 32] = Sha3_256::digest(p.contents()).into();
    let msg = signed_message(&recipient_key_hash, plaintext_hash);
    sign::sign_bytes_in(SigDomain::Signcrypt, sk_pem, &msg, sign_passphrase)
}

/// Checks the sender signature for this recipient. A signature made by a
/// pqfile version before domain separation (which signed only the plaintext
/// hash, with no context) is reported as such, never accepted.
fn verify_sender(
    vk_pem: &str,
    recipient_key_hash: &[u8; 32],
    plaintext_hash: &[u8],
    sig: &[u8],
) -> Result<(), PqfileError> {
    let msg = signed_message(recipient_key_hash, plaintext_hash);
    match sign::verify_bytes_in(SigDomain::Signcrypt, vk_pem, &msg, sig) {
        Err(PqfileError::SignatureVerificationFailed)
            if sign::verify_bytes_without_context(vk_pem, plaintext_hash, sig).is_ok() =>
        {
            Err(PqfileError::SignatureFromOlderVersion)
        }
        other => other,
    }
}

/// Hashes `reader` to the end in `CHUNK_SIZE`-sized reads without buffering
/// the whole stream in memory. Shared with [`crate::sealed_sender::seal`],
/// which needs the same "hash a `Read + Seek` stream, then rewind and encrypt
/// it" shape.
pub(crate) fn hash_stream<R: Read>(reader: &mut R) -> Result<Vec<u8>, PqfileError> {
    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = reader.read(&mut buf).map_err(PqfileError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_vec())
}

/// Reads `reader` to the end in `CHUNK_SIZE`-sized chunks, buffering every
/// byte while also SHA3-256 hashing them, and returns `(data, hash)`. Shared
/// by [`signdecrypt_bytes`] and [`crate::sealed_sender::unseal_bytes`], which
/// both need the full plaintext plus its hash before verifying a trailing
/// signature/tag over that hash.
pub(crate) fn read_all_hashing<R: Read>(reader: &mut R) -> Result<(Vec<u8>, Vec<u8>), PqfileError> {
    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut data = Vec::new();
    loop {
        let n = reader.read(&mut buf).map_err(PqfileError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        data.extend_from_slice(&buf[..n]);
    }
    Ok((data, hasher.finalize().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::keygen_bytes;
    use crate::sign::sign_keygen_bytes;
    use std::io::Cursor;

    fn do_signcrypt(plaintext: &[u8]) -> (Vec<u8>, String, String, String) {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let sk_result = sign_keygen_bytes(None).unwrap();
        let mut input = Cursor::new(plaintext);
        let mut output = Vec::new();
        signcrypt(
            &sk_result.sk_pem,
            &pub_pem,
            &mut input,
            plaintext.len() as u64,
            &mut output,
            CHUNK_SIZE,
            None,
        )
        .unwrap();
        (output, priv_pem, sk_result.vk_pem, pub_pem)
    }

    #[test]
    fn signcrypt_roundtrip_small() {
        let plaintext = b"hello signcrypt world";
        let (ciphertext, priv_pem, vk_pem, _) = do_signcrypt(plaintext);
        let mut output = Vec::new();
        signdecrypt(&priv_pem, &vk_pem, ciphertext.as_slice(), &mut output, None).unwrap();
        assert_eq!(output, plaintext);
    }

    #[test]
    fn signcrypt_roundtrip_large() {
        let plaintext: Vec<u8> = (0u8..=255).cycle().take(CHUNK_SIZE * 3 + 7).collect();
        let (ciphertext, priv_pem, vk_pem, _) = do_signcrypt(&plaintext);
        let mut output = Vec::new();
        signdecrypt(&priv_pem, &vk_pem, ciphertext.as_slice(), &mut output, None).unwrap();
        assert_eq!(output, plaintext);
    }

    #[test]
    fn slh_signcrypt_roundtrip_and_wrong_algorithm_vk_fails() {
        use crate::sign::{sign_keygen_bytes_with_algorithm, SigAlgorithm};

        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let slh = sign_keygen_bytes_with_algorithm(SigAlgorithm::SlhDsaShake192f, None).unwrap();
        let plaintext = b"signed with slh-dsa";
        let mut output = Vec::new();
        signcrypt_bytes(
            &slh.sk_pem,
            &pub_pem,
            plaintext,
            &mut output,
            CHUNK_SIZE,
            None,
        )
        .unwrap();

        // Roundtrip through both decrypt paths.
        let got = signdecrypt_bytes(&priv_pem, &slh.vk_pem, output.as_slice(), None).unwrap();
        assert_eq!(got, plaintext);
        let mut streamed = Vec::new();
        signdecrypt(
            &priv_pem,
            &slh.vk_pem,
            output.as_slice(),
            &mut streamed,
            None,
        )
        .unwrap();
        assert_eq!(streamed, plaintext);

        // Supplying an ML-DSA verifying key implies the wrong signature length,
        // so verification must fail rather than mis-parse the payload.
        let ml = sign_keygen_bytes(None).unwrap();
        let result = signdecrypt_bytes(&priv_pem, &ml.vk_pem, output.as_slice(), None);
        assert!(result.is_err());
    }

    #[test]
    fn signcrypt_wrong_verifying_key_fails() {
        let plaintext = b"test payload";
        let (ciphertext, priv_pem, _, _) = do_signcrypt(plaintext);
        let other_sk = sign_keygen_bytes(None).unwrap();
        let mut output = Vec::new();
        let result = signdecrypt(
            &priv_pem,
            &other_sk.vk_pem,
            ciphertext.as_slice(),
            &mut output,
            None,
        );
        assert!(matches!(
            result,
            Err(PqfileError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn signdecrypt_wrong_decryption_key_fails() {
        let plaintext = b"test payload";
        let (ciphertext, _, vk_pem, _) = do_signcrypt(plaintext);
        let (_, wrong_priv) = keygen_bytes(768, None).unwrap();
        let mut output = Vec::new();
        let result = signdecrypt(
            &wrong_priv,
            &vk_pem,
            ciphertext.as_slice(),
            &mut output,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn signcrypt_empty_plaintext() {
        let plaintext = b"";
        let (ciphertext, priv_pem, vk_pem, _) = do_signcrypt(plaintext);
        let mut output = Vec::new();
        signdecrypt(&priv_pem, &vk_pem, ciphertext.as_slice(), &mut output, None).unwrap();
        assert_eq!(output, plaintext);
    }

    #[test]
    fn signdecrypt_bytes_roundtrip_small() {
        let plaintext = b"signdecrypt_bytes safe roundtrip";
        let (ciphertext, priv_pem, vk_pem, _) = do_signcrypt(plaintext);
        let out = signdecrypt_bytes(&priv_pem, &vk_pem, ciphertext.as_slice(), None).unwrap();
        assert_eq!(out, plaintext);
    }

    #[test]
    fn signdecrypt_bytes_wrong_vk_returns_err() {
        let plaintext = b"test";
        let (ciphertext, priv_pem, _, _) = do_signcrypt(plaintext);
        let other_sk = sign_keygen_bytes(None).unwrap();
        let result = signdecrypt_bytes(&priv_pem, &other_sk.vk_pem, ciphertext.as_slice(), None);
        assert!(matches!(
            result,
            Err(PqfileError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn signdecrypt_bytes_returns_err_on_wrong_decryption_key() {
        let plaintext = b"test";
        let (ciphertext, _, vk_pem, _) = do_signcrypt(plaintext);
        let (_, wrong_priv) = keygen_bytes(768, None).unwrap();
        assert!(signdecrypt_bytes(&wrong_priv, &vk_pem, ciphertext.as_slice(), None).is_err());
    }

    /// Signcrypt binds the recipient for every recipient key type: the
    /// decryptor's derived public key must hash to the same bytes the sender
    /// signed over (raw PEM contents, including the hybrid's X25519 || ML-KEM
    /// layout and X-Wing's 1216-byte key).
    #[test]
    fn roundtrip_for_every_recipient_key_type() {
        let sk = sign_keygen_bytes(None).unwrap();
        let keys = [
            keygen_bytes(512, None).unwrap(),
            keygen_bytes(768, None).unwrap(),
            keygen_bytes(1024, None).unwrap(),
            crate::keygen::keygen_bytes_hybrid_768(None).unwrap(),
            crate::keygen::keygen_bytes_xwing(None).unwrap(),
            // Passphrase-protected: the hash comes from the decrypted seed.
            crate::keygen::keygen_bytes_xwing(Some("pw")).unwrap(),
        ];
        for (i, (pub_pem, priv_pem)) in keys.iter().enumerate() {
            let pp = (i == 5).then_some("pw");
            let mut ct = Vec::new();
            signcrypt_bytes(&sk.sk_pem, pub_pem, b"bound", &mut ct, CHUNK_SIZE, None).unwrap();
            let pt = signdecrypt_bytes(priv_pem, &sk.vk_pem, ct.as_slice(), pp)
                .unwrap_or_else(|e| panic!("key type #{i}: {e:?}"));
            assert_eq!(pt, b"bound");
        }
    }

    /// The audit's forwarding attack: Bob decrypts a message Alice signcrypted
    /// to him and re-encrypts the same signed payload to Carol. Carol must not
    /// accept it as sent to her by Alice.
    #[test]
    fn forwarded_message_does_not_verify_for_the_new_recipient() {
        let alice = sign_keygen_bytes(None).unwrap();
        let (bob_pub, bob_priv) = keygen_bytes(768, None).unwrap();
        let (carol_pub, carol_priv) = keygen_bytes(768, None).unwrap();

        let mut to_bob = Vec::new();
        signcrypt_bytes(
            &alice.sk_pem,
            &bob_pub,
            b"for Bob only",
            &mut to_bob,
            CHUNK_SIZE,
            None,
        )
        .unwrap();

        // Bob unwraps the raw payload (signature || plaintext) ...
        let mut payload = Vec::new();
        crate::decrypt::decrypt_stream(&bob_priv, &mut to_bob.as_slice(), &mut payload, None)
            .unwrap();
        // ... and re-encrypts it, unchanged, to Carol.
        let mut to_carol = Vec::new();
        encrypt::encrypt_stream(
            &carol_pub,
            payload.len() as u64,
            CHUNK_SIZE,
            &mut payload.as_slice(),
            &mut to_carol,
        )
        .unwrap();

        assert!(matches!(
            signdecrypt_bytes(&carol_priv, &alice.vk_pem, to_carol.as_slice(), None),
            Err(PqfileError::SignatureVerificationFailed)
        ));
        let mut out = Vec::new();
        assert!(signdecrypt(
            &carol_priv,
            &alice.vk_pem,
            to_carol.as_slice(),
            &mut out,
            None
        )
        .is_err());
        // Bob himself still verifies it.
        signdecrypt_bytes(&bob_priv, &alice.vk_pem, to_bob.as_slice(), None).unwrap();
    }

    /// A signcrypted file from before domain separation (signature over the
    /// bare plaintext hash, no context) is refused with a clear error.
    #[test]
    fn old_signcrypt_files_are_refused_with_a_clear_error() {
        let alice = sign_keygen_bytes(None).unwrap();
        let (bob_pub, bob_priv) = keygen_bytes(768, None).unwrap();
        let plaintext = b"made by an older pqfile";
        let hash = Sha3_256::digest(plaintext);
        let old_sig = crate::sign::sign_without_context_for_tests(&alice.sk_pem, &hash);
        let payload = [old_sig.as_slice(), plaintext].concat();
        let mut ct = Vec::new();
        encrypt::encrypt_stream(
            &bob_pub,
            payload.len() as u64,
            CHUNK_SIZE,
            &mut payload.as_slice(),
            &mut ct,
        )
        .unwrap();
        assert!(matches!(
            signdecrypt_bytes(&bob_priv, &alice.vk_pem, ct.as_slice(), None),
            Err(PqfileError::SignatureFromOlderVersion)
        ));
    }
}
