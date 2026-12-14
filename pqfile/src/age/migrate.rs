//! Re-encrypt classic age files to post-quantum recipients (`age-migrate`
//! feature).
//!
//! Files encrypted to classic age keys (X25519, `age1…`) or to a passphrase
//! (scrypt) can be read by anyone who later records them and gets a
//! cryptographically relevant quantum computer ("harvest now, decrypt
//! later"). age 1.4 asks users to re-encrypt them but ships no tool for it.
//! [`reencrypt`] does it one file at a time: it decrypts the old file and
//! streams the plaintext straight into a new age file for X-Wing
//! (`age1pq1…`) recipients, so the plaintext never touches disk. It also
//! returns a SHA3-256 digest of the plaintext, which a caller can compare
//! with [`plaintext_digest`] of the new file (decrypted with the new private
//! key) before replacing the original.
//!
//! This is the only place pqfile decrypts classic age files: the `age`
//! crate's `legacy-decrypt` code is compiled in only with this feature, and
//! [`super::file::decrypt`] keeps refusing classic files. Files that already
//! have a post-quantum recipient are reported as such and left alone.
//!
//! The new file is encrypted only to the given recipients. If the original
//! was encrypted to several people, the others lose access unless they are
//! listed too.

use std::io::{self, BufRead, BufReader, Read, Write};

use rage::armor::ArmoredReader;
use rage::secrecy::SecretString;
use sha3::{Digest, Sha3_256};

use crate::error::PqfileError;

/// The keys that can open the old files.
#[derive(Default)]
pub struct OldKeys {
    identities: Vec<Box<dyn rage::Identity + Send + Sync>>,
    passphrase: Option<rage::scrypt::Identity>,
}

impl OldKeys {
    /// No keys yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds every identity in an age identity file (classic `AGE-SECRET-KEY-1…`
    /// and post-quantum `AGE-SECRET-KEY-PQ-1…` lines; comments and blank lines
    /// are skipped). Returns how many were added. Plugin identities are not
    /// supported. Errors never echo the file's contents.
    pub fn add_identity_file(&mut self, text: &str) -> Result<usize, PqfileError> {
        let file = rage::IdentityFile::from_buffer(text.as_bytes()).map_err(|_| {
            PqfileError::InvalidPem(
                "not a usable age identity file (plugin identities aren't supported)".to_owned(),
            )
        })?;
        let ids = file
            .into_identities()
            .map_err(|_| PqfileError::InvalidPem("could not load the age identities".to_owned()))?;
        let n = ids.len();
        self.identities.extend(ids);
        Ok(n)
    }

    /// Sets the passphrase for passphrase-encrypted (scrypt) age files. The
    /// age crate caps the scrypt work it will do at about 16 times its
    /// calibrated target, so a hostile file can't demand hours of work.
    pub fn set_passphrase(&mut self, passphrase: &str) {
        self.passphrase = Some(rage::scrypt::Identity::new(SecretString::from(
            passphrase.to_owned(),
        )));
    }

    /// True if no identity or passphrase has been added.
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty() && self.passphrase.is_none()
    }
}

/// What [`reencrypt`] did with one input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Re-encrypted. `plaintext_digest` is SHA3-256 of the plaintext.
    Migrated {
        /// Plaintext length in bytes.
        plaintext_len: u64,
        /// SHA3-256 of the plaintext, for verifying the new file.
        plaintext_digest: [u8; 32],
        /// Whether the input (and so the output) is ASCII-armored.
        armored: bool,
    },
    /// Already has a post-quantum recipient; nothing written.
    AlreadyPostQuantum,
    /// Not an age file; nothing written.
    NotAgeFile,
}

/// A reader that hashes and counts everything read through it.
struct HashingReader<R> {
    inner: R,
    hasher: Sha3_256,
    len: u64,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }
}

/// Largest age header [`scan_header`] reads before giving up on classifying
/// it. Far above any real header (each recipient stanza is a few hundred
/// bytes to about 1.6 KiB for `mlkem768x25519`).
const MAX_SCANNED_HEADER: usize = 1024 * 1024;

/// Reads the (dearmored) age header, up to and including its `---` MAC line,
/// and reports whether every recipient stanza in it is post-quantum.
///
/// Returns the bytes read, which the caller must put back in front of the
/// stream for the age parser. The age crate itself can only answer "is there
/// a stanza with this tag", which treats a file encrypted to both an X25519
/// and an X-Wing recipient as already post-quantum. It isn't: anyone who
/// records it can still open it through the X25519 stanza once X25519 falls.
///
/// A stanza counts as post-quantum if its tag is `mlkem768x25519`. Grease
/// stanzas (`*-grease`, random filler rage adds to every header) are ignored.
/// Every other tag (`X25519`, `scrypt`, `ssh-*`, plugin tags) makes the file
/// classic. A header that is malformed or too large to scan is reported as
/// not post-quantum, and the age parser then decides whether it is valid.
fn scan_header<R: BufRead>(input: &mut R) -> Result<(Vec<u8>, bool), PqfileError> {
    let mut header = Vec::new();
    let mut pq_stanzas = 0usize;
    let mut classic_stanzas = 0usize;
    loop {
        let start = header.len();
        let n = input
            .take((MAX_SCANNED_HEADER - start) as u64)
            .read_until(b'\n', &mut header)
            .map_err(super::file::map_io)?;
        let line = &header[start..];
        if n == 0
            || !line.ends_with(
                b"
",
            )
        {
            // EOF, or the size cap, before the header ended.
            return Ok((header, false));
        }
        if line.starts_with(b"---") {
            break;
        }
        if let Some(rest) = line.strip_prefix(b"-> ") {
            let tag = rest
                .split(|b| *b == b' ' || *b == b'\n')
                .next()
                .unwrap_or_default();
            if tag == super::file::PQ_STANZA_TAG.as_bytes() {
                pq_stanzas += 1;
            } else if !tag.ends_with(b"-grease") {
                classic_stanzas += 1;
            }
        }
    }
    Ok((header, pq_stanzas > 0 && classic_stanzas == 0))
}

fn invalid_input(msg: &str) -> PqfileError {
    PqfileError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned()))
}

/// Re-encrypts one age file from `input` to the X-Wing public key PEMs in
/// `recipient_pems`, writing the new file to `output` (armored if the input
/// was). Writes nothing for a file that isn't an age file or already has a
/// post-quantum recipient.
///
/// On error, `output` may hold a partial file and must be discarded.
pub fn reencrypt<R: Read, W: Write>(
    input: R,
    old_keys: &OldKeys,
    recipient_pems: &[&str],
    output: &mut W,
) -> Result<Outcome, PqfileError> {
    let mut input = BufReader::new(input);
    let prefix = input.fill_buf()?;
    if !super::is_age_file(prefix) {
        return Ok(Outcome::NotAgeFile);
    }
    let armored = !prefix.starts_with(b"age-encryption.org/");

    let mut armored_input = ArmoredReader::new(input);
    let (header, fully_post_quantum) = scan_header(&mut armored_input)?;
    let decryptor = rage::Decryptor::new_buffered(io::Cursor::new(header).chain(armored_input))
        .map_err(|_| invalid_input("invalid or unsupported age file"))?;
    if fully_post_quantum {
        return Ok(Outcome::AlreadyPostQuantum);
    }

    let reader = if decryptor.is_scrypt() {
        let id = old_keys.passphrase.as_ref().ok_or_else(|| {
            invalid_input("this file is passphrase-encrypted; give its passphrase")
        })?;
        decryptor.decrypt(std::iter::once(id as &dyn rage::Identity))
    } else {
        decryptor.decrypt(
            old_keys
                .identities
                .iter()
                .map(|i| i.as_ref() as &dyn rage::Identity),
        )
    }
    .map_err(|e| match e {
        rage::DecryptError::NoMatchingKeys => {
            invalid_input("this file is not encrypted to any of the given identities")
        }
        rage::DecryptError::ExcessiveWork { .. } => {
            invalid_input("the file's scrypt work factor is too high to try")
        }
        rage::DecryptError::Io(e) => super::file::map_io(e),
        _ => PqfileError::DecryptionFailure,
    })?;

    let mut hashing = HashingReader {
        inner: reader,
        hasher: Sha3_256::new(),
        len: 0,
    };
    super::file::encrypt(recipient_pems, &mut hashing, output, armored).map_err(|e| match e {
        // A read error here comes from decrypting the old file.
        PqfileError::Io(e) => super::file::map_io(e),
        other => other,
    })?;
    Ok(Outcome::Migrated {
        plaintext_len: hashing.len,
        plaintext_digest: hashing.hasher.finalize().into(),
        armored,
    })
}

/// Decrypts a post-quantum age file with an X-Wing private key and returns
/// `(SHA3-256 of the plaintext, plaintext length)`, without keeping the
/// plaintext. Used to check a migrated file before the original is replaced.
pub fn plaintext_digest<R: Read>(
    input: R,
    privkey_pem: &str,
    passphrase: Option<&str>,
) -> Result<([u8; 32], u64), PqfileError> {
    struct HashingWriter(Sha3_256, u64);
    impl Write for HashingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.update(buf);
            self.1 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut w = HashingWriter(Sha3_256::new(), 0);
    super::file::decrypt(privkey_pem, passphrase, input, &mut w)?;
    Ok((w.0.finalize().into(), w.1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{keygen_bytes, keygen_bytes_xwing};

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/age_migrate/");
    const MSG: &[u8] = b"classic age file, migrate me to post-quantum\n";

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{DIR}{name}")).unwrap()
    }

    fn classic_keys() -> OldKeys {
        let mut k = OldKeys::new();
        let text = String::from_utf8(fixture("classic_identity.txt")).unwrap();
        assert_eq!(k.add_identity_file(&text).unwrap(), 1);
        k
    }

    fn migrate_and_check(name: &str, keys: &OldKeys, expect: &[u8], armored: bool) {
        let (pub_pem, priv_pem) = keygen_bytes_xwing(None).unwrap();
        let mut out = Vec::new();
        let outcome = reencrypt(fixture(name).as_slice(), keys, &[&pub_pem], &mut out).unwrap();
        let Outcome::Migrated {
            plaintext_len,
            plaintext_digest: digest,
            armored: was_armored,
        } = outcome
        else {
            panic!("{name}: {outcome:?}");
        };
        assert_eq!(was_armored, armored);
        assert_eq!(plaintext_len, expect.len() as u64);
        assert_eq!(digest, <[u8; 32]>::from(Sha3_256::digest(expect)));
        // The new file is post-quantum, opens with the new key, and matches.
        assert_eq!(
            plaintext_digest(out.as_slice(), &priv_pem, None).unwrap(),
            (digest, plaintext_len)
        );
        let mut pt = Vec::new();
        crate::age::file::decrypt(&priv_pem, None, out.as_slice(), &mut pt).unwrap();
        assert_eq!(pt, expect);
        // And it is now reported as already post-quantum.
        assert_eq!(
            reencrypt(out.as_slice(), keys, &[&pub_pem], &mut Vec::new()).unwrap(),
            Outcome::AlreadyPostQuantum
        );
    }

    #[test]
    fn migrates_classic_x25519_files() {
        let keys = classic_keys();
        migrate_and_check("classic_x25519.age", &keys, MSG, false);
        migrate_and_check("classic_x25519_armored.age", &keys, MSG, true);
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
        migrate_and_check("classic_x25519_big.age", &keys, &big, false);
    }

    #[test]
    fn migrates_passphrase_files() {
        let mut keys = OldKeys::new();
        keys.set_passphrase("correct horse battery staple");
        migrate_and_check("classic_scrypt.age", &keys, MSG, false);

        let mut wrong = OldKeys::new();
        wrong.set_passphrase("wrong");
        assert!(reencrypt(
            fixture("classic_scrypt.age").as_slice(),
            &wrong,
            &[&keygen_bytes_xwing(None).unwrap().0],
            &mut Vec::new()
        )
        .is_err());
        // An identity file alone can't open a passphrase file.
        let err = reencrypt(
            fixture("classic_scrypt.age").as_slice(),
            &classic_keys(),
            &[&keygen_bytes_xwing(None).unwrap().0],
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("passphrase"), "{err}");
    }

    #[test]
    fn wrong_identity_tamper_and_skips() {
        let (pub_pem, _) = keygen_bytes_xwing(None).unwrap();
        // A real identity, just not one the file was encrypted to.
        let (_, other_priv) = keygen_bytes_xwing(None).unwrap();
        let mut other = OldKeys::new();
        let text = crate::age::export_identity(&other_priv, None).unwrap();
        assert_eq!(other.add_identity_file(&text).unwrap(), 1);
        let err = reencrypt(
            fixture("classic_x25519.age").as_slice(),
            &other,
            &[&pub_pem],
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not encrypted"), "{err}");

        let mut bad = fixture("classic_x25519_big.age");
        let i = bad.len() - 5;
        bad[i] ^= 1;
        assert!(reencrypt(
            bad.as_slice(),
            &classic_keys(),
            &[&pub_pem],
            &mut Vec::new()
        )
        .is_err());

        assert_eq!(
            reencrypt(
                &b"PQFL not age"[..],
                &classic_keys(),
                &[&pub_pem],
                &mut Vec::new()
            )
            .unwrap(),
            Outcome::NotAgeFile
        );

        // Recipients must be X-Wing keys.
        let (pub768, _) = keygen_bytes(768, None).unwrap();
        assert!(reencrypt(
            fixture("classic_x25519.age").as_slice(),
            &classic_keys(),
            &[&pub768],
            &mut Vec::new()
        )
        .is_err());
    }

    /// A header with both an X25519 and an X-Wing stanza is still
    /// harvestable through the X25519 one, so it must not be skipped as
    /// "already post-quantum". age refuses to write such files itself
    /// (`IncompatibleRecipients`), so one is built here by splicing the
    /// X25519 stanza of a classic file into a post-quantum file's header.
    /// That breaks the header MAC, so the expected result is a decrypt
    /// error: what matters is that migration was attempted at all.
    #[test]
    fn mixed_classic_and_pq_header_is_not_skipped() {
        let (pq_pub, _) = keygen_bytes_xwing(None).unwrap();
        let mut pq_file = Vec::new();
        crate::age::file::encrypt(&[&pq_pub], &mut &MSG[..], &mut pq_file, false).unwrap();
        let classic = fixture("classic_x25519.age");

        let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
        let x_start = find(&classic, b"\n-> X25519 ").unwrap() + 1;
        let x_end = x_start + find(&classic[x_start..], b"\n-").unwrap() + 1;
        let insert_at = find(&pq_file, b"\n").unwrap() + 1;
        let mut mixed = pq_file[..insert_at].to_vec();
        mixed.extend_from_slice(&classic[x_start..x_end]);
        mixed.extend_from_slice(&pq_file[insert_at..]);

        // Before the splice the file is post-quantum and skipped.
        assert_eq!(
            reencrypt(
                pq_file.as_slice(),
                &classic_keys(),
                &[&pq_pub],
                &mut Vec::new()
            )
            .unwrap(),
            Outcome::AlreadyPostQuantum
        );
        let res = reencrypt(
            mixed.as_slice(),
            &classic_keys(),
            &[&pq_pub],
            &mut Vec::new(),
        );
        assert!(
            !matches!(res, Ok(Outcome::AlreadyPostQuantum)),
            "mixed header was skipped: {res:?}"
        );
    }

    #[test]
    fn scan_header_classifies_stanzas() {
        let scan = |h: &str| scan_header(&mut h.as_bytes()).unwrap().1;
        let pq = "-> mlkem768x25519 abc\nAAAA\n";
        let grease = "-> x-grease a b\n\n";
        let x25519 = "-> X25519 abc\nAAAA\n";
        let wrap = |stanzas: &str| format!("age-encryption.org/v1\n{stanzas}--- mac\n");
        assert!(scan(&wrap(pq)));
        assert!(scan(&wrap(&format!("{pq}{grease}{pq}"))));
        assert!(!scan(&wrap(&format!("{pq}{x25519}"))));
        assert!(!scan(&wrap("-> piv-p256 abc\nAAAA\n")));
        assert!(!scan(&wrap(grease)), "grease alone is not post-quantum");
        assert!(
            !scan(&format!("age-encryption.org/v1\n{pq}")),
            "no MAC line"
        );
        // The scanned bytes are returned intact for the age parser.
        let h = wrap(pq) + "payload";
        let mut r = h.as_bytes();
        let (bytes, _) = scan_header(&mut r).unwrap();
        assert_eq!(bytes, wrap(pq).as_bytes());
        assert_eq!(r, b"payload");
    }

    #[test]
    fn identity_file_errors_do_not_echo() {
        let mut k = OldKeys::new();
        let err = k
            .add_identity_file("AGE-PLUGIN-SECRETSTUFF-1QQQQ")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SECRETSTUFF"), "{err}");
        assert!(k.is_empty());
    }
}
