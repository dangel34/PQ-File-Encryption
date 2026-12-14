//! End-to-end tests for X-Wing keys (`KEM_VARIANT_XWING`) through every
//! public path that takes a KEM key: every file format that carries a KEM
//! ciphertext, passphrase-protected keys, typed keys, recipient strings,
//! Shamir splitting, re-passphrasing, rekeying and cross-variant recipient
//! sets. The KEM itself is checked against the official draft vectors in
//! `src/xwing.rs`.

use std::io::Cursor;

use pqfile::decrypt::{decrypt_stream, decrypt_stream_parallel, decrypt_stream_stealth};
use pqfile::encrypt::{
    encrypt_stream, encrypt_stream_multi, encrypt_stream_multi_anon,
    encrypt_stream_multi_anon_padded, encrypt_stream_stealth,
};
use pqfile::error::PqfileError;
use pqfile::format::{KEM_VARIANT_XWING, XWING_CT_LEN, XWING_EK_LEN};
use pqfile::keygen::{keygen_bytes, keygen_bytes_hybrid_768, keygen_bytes_xwing};
use pqfile::{PqfPrivateKey, PqfPublicKey, CHUNK_SIZE};

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn decrypt(privkey: &str, ct: &[u8], pp: Option<&str>) -> Result<Vec<u8>, PqfileError> {
    let mut out = Vec::new();
    decrypt_stream(privkey, &mut Cursor::new(ct), &mut out, pp)?;
    Ok(out)
}

fn encrypt_single(pubkey: &str, pt: &[u8]) -> Vec<u8> {
    let mut ct = Vec::new();
    encrypt_stream(
        pubkey,
        pt.len() as u64,
        CHUNK_SIZE,
        &mut Cursor::new(pt),
        &mut ct,
    )
    .unwrap();
    ct
}

#[test]
fn keygen_produces_xwing_pems() {
    let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
    assert!(pub_pem.contains("-----BEGIN X-WING PUBLIC KEY-----"));
    assert!(priv_pem.contains("-----BEGIN X-WING PRIVATE KEY-----"));
    let pk = PqfPublicKey::from_pem(&pub_pem).unwrap();
    assert_eq!(pk.kem_variant(), KEM_VARIANT_XWING);
    assert_eq!(pk.algorithm_name(), "X-Wing");
    assert_eq!(pem::parse(&pub_pem).unwrap().contents().len(), XWING_EK_LEN);

    // keygen_bytes dispatches on the variant id too.
    let (p2, _) = keygen_bytes(KEM_VARIANT_XWING, None).unwrap();
    assert_eq!(
        PqfPublicKey::from_pem(&p2).unwrap().kem_variant(),
        KEM_VARIANT_XWING
    );
}

#[test]
fn single_recipient_roundtrip_all_sizes() {
    let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
    for len in [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE * 3 + 7] {
        let pt = data(len);
        let ct = encrypt_single(&pub_pem, &pt);
        assert_eq!(decrypt(&priv_pem, &ct, None).unwrap(), pt, "len {len}");
        let mut par = Vec::new();
        decrypt_stream_parallel(&priv_pem, &mut Cursor::new(&ct), &mut par, None, 4).unwrap();
        assert_eq!(par, pt, "parallel, len {len}");
    }
}

#[test]
fn header_carries_xwing_variant_and_ciphertext() {
    let (pub_pem, _) = keygen_bytes_xwing(None).unwrap();
    let ct = encrypt_single(&pub_pem, b"hello");
    let info = pqfile::inspect_stream(&mut Cursor::new(&ct)).unwrap();
    let dbg = format!("{info:?}");
    assert!(dbg.contains(&KEM_VARIANT_XWING.to_string()), "{dbg}");
    assert!(ct.len() > XWING_CT_LEN);
}

#[test]
fn passphrase_protected_key() {
    let (pub_pem, priv_pem) = keygen_bytes_xwing(Some("correct horse")).unwrap();
    assert!(priv_pem.contains("X-WING ENCRYPTED PRIVATE KEY"));
    let pt = data(5000);
    let ct = encrypt_single(&pub_pem, &pt);
    assert!(matches!(
        decrypt(&priv_pem, &ct, None),
        Err(PqfileError::PassphraseRequired)
    ));
    assert!(matches!(
        decrypt(&priv_pem, &ct, Some("wrong")),
        Err(PqfileError::WrongPassphrase)
    ));
    assert_eq!(decrypt(&priv_pem, &ct, Some("correct horse")).unwrap(), pt);

    let k = PqfPrivateKey::from_pem(&priv_pem).unwrap();
    assert!(k.is_encrypted());
    assert_eq!(k.kem_variant(), KEM_VARIANT_XWING);
    let derived = k.to_public_key(Some("correct horse")).unwrap();
    assert_eq!(
        derived.as_pem(),
        PqfPublicKey::from_pem(&pub_pem).unwrap().as_pem()
    );

    let re =
        pqfile::repassphrase::repassphrase(&priv_pem, "correct horse", "battery", false).unwrap();
    assert_eq!(decrypt(&re.privkey_pem, &ct, Some("battery")).unwrap(), pt);
}

#[test]
fn wrong_key_and_variant_mismatch_fail_cleanly() {
    let (pub_a, _) = keygen_bytes_xwing(None).unwrap();
    let (_, priv_b) = keygen_bytes_xwing(None).unwrap();
    let ct = encrypt_single(&pub_a, b"secret");
    assert!(decrypt(&priv_b, &ct, None).is_err());

    // A hybrid key must not be able to read an X-Wing file (or vice versa).
    let (_, hybrid_priv) = keygen_bytes_hybrid_768(None).unwrap();
    assert!(decrypt(&hybrid_priv, &ct, None).is_err());
    let (hybrid_pub, _) = keygen_bytes_hybrid_768(None).unwrap();
    let (_, xwing_priv) = keygen_bytes_xwing(None).unwrap();
    let hct = encrypt_single(&hybrid_pub, b"secret");
    assert!(decrypt(&xwing_priv, &hct, None).is_err());
}

#[test]
fn multi_recipient_formats_with_mixed_variants() {
    let (x_pub, x_priv) = keygen_bytes_xwing(None).unwrap();
    let (m_pub, m_priv) = keygen_bytes(1024, None).unwrap();
    let (h_pub, h_priv) = keygen_bytes_hybrid_768(None).unwrap();
    let pubs = [x_pub.as_str(), m_pub.as_str(), h_pub.as_str()];
    let pt = data(CHUNK_SIZE + 99);

    type Enc = fn(
        &[&str],
        u64,
        &mut dyn std::io::Read,
        &mut dyn std::io::Write,
    ) -> Result<(), PqfileError>;
    let formats: [(&str, Enc); 3] = [
        ("v4", encrypt_stream_multi),
        ("v8 anonymous", encrypt_stream_multi_anon),
        ("v9 padded", encrypt_stream_multi_anon_padded),
    ];
    for (name, enc) in formats {
        let mut ct = Vec::new();
        enc(&pubs, pt.len() as u64, &mut Cursor::new(&pt), &mut ct).unwrap();
        for (who, privkey) in [
            ("x-wing", &x_priv),
            ("ml-kem-1024", &m_priv),
            ("hybrid", &h_priv),
        ] {
            assert_eq!(decrypt(privkey, &ct, None).unwrap(), pt, "{name} / {who}");
        }
        let (_, outsider) = keygen_bytes_xwing(None).unwrap();
        assert!(decrypt(&outsider, &ct, None).is_err(), "{name}: outsider");
    }
}

#[test]
fn stealth_roundtrip() {
    let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
    let pt = data(10_000);
    let mut ct = Vec::new();
    encrypt_stream_stealth(&pub_pem, pt.len() as u64, &mut Cursor::new(&pt), &mut ct).unwrap();
    let mut out = Vec::new();
    decrypt_stream_stealth(&priv_pem, &mut Cursor::new(&ct), &mut out, None).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn recipient_string_roundtrip() {
    let (pub_pem, _) = keygen_bytes_xwing(None).unwrap();
    let rs = pqfile::recipient_string::encode_pubkey(&pub_pem).unwrap();
    assert!(rs.starts_with("pqf1"));
    let back = pqfile::recipient_string::decode_pubkey(&rs).unwrap();
    assert_eq!(
        PqfPublicKey::from_pem(&back).unwrap().as_pem(),
        PqfPublicKey::from_pem(&pub_pem).unwrap().as_pem()
    );
}

#[test]
fn shamir_split_and_reconstruct() {
    for pp in [None, Some("pw")] {
        let (pub_pem, priv_pem) = keygen_bytes_xwing(pp).unwrap();
        let split = pqfile::shamir::split_key(&priv_pem, 2, 3, pp).unwrap();
        assert!(split.share_pems[0].contains("X-WING KEY SHARE"));
        let shares: Vec<&str> = split
            .share_pems
            .iter()
            .map(String::as_str)
            .skip(1)
            .collect();
        let (rec_pub, rec_priv) = pqfile::shamir::reconstruct_key(&shares).unwrap();
        assert_eq!(
            PqfPublicKey::from_pem(&rec_pub).unwrap().as_pem(),
            PqfPublicKey::from_pem(&pub_pem).unwrap().as_pem()
        );
        let ct = encrypt_single(&pub_pem, b"split me");
        assert_eq!(decrypt(&rec_priv, &ct, None).unwrap(), b"split me");
    }
}

#[test]
fn rekey_to_and_from_xwing() {
    // rekey turns a v3/v5 file into a v4 one (and does not take v4 input),
    // so each direction starts from a freshly encrypted file.
    let (mlkem_pub, mlkem_priv) = keygen_bytes(768, None).unwrap();
    let (xwing_pub, xwing_priv) = keygen_bytes_xwing(None).unwrap();
    let pt = data(3 * CHUNK_SIZE);
    for (from_pub, from_priv, to_pub, to_priv) in [
        (&mlkem_pub, &mlkem_priv, &xwing_pub, &xwing_priv),
        (&xwing_pub, &xwing_priv, &mlkem_pub, &mlkem_priv),
    ] {
        let ct = encrypt_single(from_pub, &pt);
        let mut rekeyed = Vec::new();
        pqfile::rekey::rekey_stream(from_priv, to_pub, &mut Cursor::new(&ct), &mut rekeyed, None)
            .unwrap();
        assert_eq!(decrypt(to_priv, &rekeyed, None).unwrap(), pt);
        assert!(decrypt(from_priv, &rekeyed, None).is_err());
    }
}

#[test]
fn tampered_kem_ciphertext_is_rejected() {
    let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
    let ct = encrypt_single(&pub_pem, &data(100));
    // Flip a byte in the X25519 part and in the ML-KEM part of the KEM
    // ciphertext; both must fail authentication, never decrypt to garbage.
    let kem_start = 7; // magic(4) + version(1) + kem_variant(2)
    for off in [kem_start + 10, kem_start + XWING_CT_LEN - 5] {
        let mut bad = ct.clone();
        bad[off] ^= 0x01;
        assert!(decrypt(&priv_pem, &bad, None).is_err(), "offset {off}");
    }
}
