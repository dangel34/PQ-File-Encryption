//! PEM parsing for secret material (private keys, Shamir shares).
//!
//! `pem::parse` leaves secret bytes behind in freed memory: it copies the
//! base64 body (minus whitespace) into a plain `String` before decoding, and
//! the decoded `Pem::contents` is a plain `Vec<u8>`. For an unencrypted
//! private key both are the raw seed (base64 is a reversible encoding).
//!
//! [`parse`] accepts exactly the inputs `pem::parse` (pem 4.0.1) accepts and
//! returns the same `pem::PemError` for every input it rejects, so call sites
//! keep their existing error handling and messages. The difference is that
//! the base64 copy and the decoded contents both live in `Zeroizing`
//! buffers. Neither buffer reallocates while it fills (both are sized up
//! front), so no unzeroized copy is left behind by growth either. The
//! framing logic is a port of pem 4's own parser (`pem/src/parser.rs`, which
//! is private to that crate), and a differential test below checks it
//! against `pem::parse` on arbitrary input.
//!
//! [`encode`] is the matching writer: byte-identical to `pem::encode` (CRLF
//! line endings, 64-column base64), but the base64 copy of the body lives in
//! a zeroizing buffer and the output is allocated once at its exact final
//! size. `pem::encode` keeps the base64 in a plain `String` and grows its
//! output with repeated `write!`, leaving copies of an unencrypted seed in
//! freed memory. The returned text itself is the caller's to wipe.
//!
//! Public keys, certificates and signatures are not secret and keep using
//! `pem::parse` / `pem::encode` directly. Passphrase-encrypted key bodies are
//! ciphertext, so either encoder is fine for them.

use base64::Engine as _;
use pem::PemError;
use zeroize::Zeroizing;

/// A parsed PEM block whose decoded contents are zeroized on drop.
pub(crate) struct SecretPem {
    tag: String,
    contents: Zeroizing<Vec<u8>>,
}

impl SecretPem {
    /// The PEM label, e.g. `ML-KEM-768 PRIVATE KEY`. Labels are not secret.
    pub(crate) fn tag(&self) -> &str {
        &self.tag
    }

    /// The decoded body.
    pub(crate) fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// The decoded body, still zeroized on drop.
    pub(crate) fn into_contents(self) -> Zeroizing<Vec<u8>> {
        self.contents
    }
}

/// Parse the first PEM block in `input`, as `pem::parse` does, but keep every
/// copy of the secret body in zeroizing memory.
pub(crate) fn parse<B: AsRef<[u8]>>(input: B) -> Result<SecretPem, PemError> {
    let caps = parser_inner(input.as_ref()).ok_or(PemError::MalformedFraming)?;

    // Same checks, in the same order, as pem 4's `Pem::new_from_captures`, so
    // malformed input yields the identical error.
    let tag = core::str::from_utf8(caps.begin).map_err(PemError::NotUtf8)?;
    if tag.is_empty() {
        return Err(PemError::MissingBeginTag);
    }
    let tag_end = core::str::from_utf8(caps.end).map_err(PemError::NotUtf8)?;
    if tag_end.is_empty() {
        return Err(PemError::MissingEndTag);
    }
    if tag != tag_end {
        return Err(PemError::MismatchedTags(tag.into(), tag_end.into()));
    }

    let raw_data = core::str::from_utf8(caps.data).map_err(PemError::NotUtf8)?;
    let contents = decode_data(raw_data)?;

    // pem rejects any header line without a ':'. pqfile never writes headers,
    // but matching the check keeps acceptance identical.
    let headers = core::str::from_utf8(caps.headers).map_err(PemError::NotUtf8)?;
    if let Some(bad) = headers.lines().find(|l| !l.contains(':')) {
        return Err(PemError::InvalidHeader(bad.to_string()));
    }

    Ok(SecretPem {
        tag: tag.to_string(),
        contents,
    })
}

fn decode_data(raw_data: &str) -> Result<Zeroizing<Vec<u8>>, PemError> {
    // Capacity is the full input length, so collecting the non-whitespace
    // characters never reallocates.
    let mut data = Zeroizing::new(String::with_capacity(raw_data.len()));
    data.extend(raw_data.chars().filter(|c| !c.is_whitespace()));

    // `Engine::decode` allocates its output once at a conservative size and
    // only truncates, so wrapping the result loses no unzeroized copy.
    // `Zeroizing<Vec<u8>>` clears the whole capacity on drop, not only `len`.
    base64::engine::general_purpose::STANDARD
        .decode(data.as_bytes())
        .map(Zeroizing::new)
        .map_err(PemError::InvalidData)
}

// ── Framing: a direct port of pem 4.0.0 `src/parser.rs` ──────────────────────

struct Captures<'a> {
    begin: &'a [u8],
    headers: &'a [u8],
    data: &'a [u8],
    end: &'a [u8],
}

// Equivalent to the regex
// "(?s)-----BEGIN (?P<begin>.*?)-----[ \t\n\r]*(?P<data>.*?)-----END (?P<end>.*?)-----[ \t\n\r]*"
fn parser_inner(input: &[u8]) -> Option<Captures<'_>> {
    let (input, begin) = parse_begin(input)?;
    let (input, payload) = read_until(input, b"-----END ")?;
    let (headers, data) = extract_headers_and_data(payload);
    let (_, end) = read_until(input, b"-----")?;
    Some(Captures {
        begin,
        headers,
        data,
        end,
    })
}

fn parse_begin(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (input, _) = read_until(input, b"-----BEGIN ")?;
    let (input, begin) = read_until(input, b"-----")?;
    Some((skip_whitespace(input), begin))
}

fn extract_headers_and_data(input: &[u8]) -> (&[u8], &[u8]) {
    if let Some((rest, headers)) = read_until(input, b"\n\n") {
        (headers, rest)
    } else if let Some((rest, headers)) = read_until(input, b"\r\n\r\n") {
        (headers, rest)
    } else {
        (&[], input)
    }
}

fn skip_whitespace(mut input: &[u8]) -> &[u8] {
    while let Some(b' ' | b'\t' | b'\n' | b'\r') = input.first() {
        input = &input[1..];
    }
    input
}

// Equivalent to `(.*?)` followed by `marker`. Returns the input after the
// marker and the bytes before it. Matches pem 4.0.1's search (first exact
// occurrence of `marker`, so a partial match that overlaps the real marker,
// such as `------BEGIN `, no longer hides it), so both parsers split every
// input identically.
fn read_until<'a>(input: &'a [u8], marker: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    if marker.is_empty() {
        return Some((&[], input));
    }
    let pos = input.windows(marker.len()).position(|w| w == marker)?;
    Some((&input[pos + marker.len()..], &input[..pos]))
}

/// Encodes `body` under `tag` exactly as `pem::encode(&Pem::new(tag, body))`
/// would, without leaving copies of `body` (or its base64) in freed memory.
pub(crate) fn encode(tag: &str, body: &[u8]) -> String {
    const LINE_WRAP: usize = 64;
    const EOL: &str = "\r\n";
    let b64_len = base64::encoded_len(body.len(), true).expect("key-sized input");
    let mut b64 = Zeroizing::new(vec![0u8; b64_len]);
    let written = base64::engine::general_purpose::STANDARD
        .encode_slice(body, &mut b64[..])
        .expect("buffer sized by encoded_len");
    debug_assert_eq!(written, b64_len);

    let begin_end = "-----BEGIN -----".len() + "-----END -----".len() + 2 * (tag.len() + EOL.len());
    let capacity = begin_end + b64_len + b64_len.div_ceil(LINE_WRAP) * EOL.len();
    let mut out = String::with_capacity(capacity);
    out.push_str("-----BEGIN ");
    out.push_str(tag);
    out.push_str("-----");
    out.push_str(EOL);
    for line in b64.chunks(LINE_WRAP) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push_str(EOL);
    }
    out.push_str("-----END ");
    out.push_str(tag);
    out.push_str("-----");
    out.push_str(EOL);
    debug_assert_eq!(
        out.len(),
        capacity,
        "sized exactly, so it never reallocated"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_same_as_pem(input: &[u8]) {
        match (pem::parse(input), parse(input)) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.tag(), b.tag());
                assert_eq!(a.contents(), b.contents());
            }
            (Err(a), Err(b)) => assert_eq!(a, b),
            (a, b) => panic!(
                "pem::parse and secret_pem::parse disagree on {input:?}: {:?} vs {:?}",
                a.map(|p| p.tag().to_string()),
                b.map(|p| p.tag().to_string())
            ),
        }
    }

    #[test]
    fn round_trips_a_real_key() {
        let body: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        let encoded = pem::encode(&pem::Pem::new("ML-KEM-768 PRIVATE KEY", body.clone()));
        let p = parse(&encoded).unwrap();
        assert_eq!(p.tag(), "ML-KEM-768 PRIVATE KEY");
        assert_eq!(p.contents(), body.as_slice());
        assert_eq!(*p.into_contents(), body);
        assert_same_as_pem(encoded.as_bytes());
    }

    #[test]
    fn matches_pem_on_edge_cases() {
        let cases: &[&[u8]] = &[
            b"",
            b"-----BEGIN -----\nAAAA\n-----END -----\n",
            b"-----BEGIN A-----\nAAAA\n-----END B-----\n",
            b"-----BEGIN A-----\nAA!A\n-----END A-----\n",
            b"-----BEGIN A-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END A-----\n",
            b"-----BEGIN A-----\nno colon\n\nAAAA\n-----END A-----\n",
            b"-----BEGIN A-----\r\nK: v\r\n\r\nAA\r\nAA\r\n-----END A-----\r\n",
            b"junk before -----BEGIN A-----\nAAAA\n-----END A----- junk after",
            b"-----BEGIN A-----\nAAAA\n-----END A",
            b"-----BEGIN A-----\nAAAA\n",
            b"-----BEGIN \xff-----\nAAAA\n-----END \xff-----\n",
            b"-----BEGIN A-----\n\xff\n-----END A-----\n",
            b"----BEGIN A-----\nAAAA\n-----END A-----\n",
            b"------BEGIN A-----\nAAAA\n-----END A-----\n",
            b"-----B-----BEGIN A-----\nAAAA\n-----END A-----\n",
            b"-----BEGIN A-----\nK: v\r\r\n\r\nAAAA\n-----END A-----\n",
            b"-----BEGIN A-----\n-----END A-----\n",
            b"-----BEGIN A-----\nAAA=\n-----END A-----\n",
        ];
        for c in cases {
            assert_same_as_pem(c);
        }
    }

    // proptest is a dev-dependency only off wasm32 (see Cargo.toml), so the
    // property tests are left out of the wasm smoke-test build; the fixed
    // cases above still run there.
    #[cfg(not(target_arch = "wasm32"))]
    mod props {
        use super::*;
        use proptest::prelude::*;

        // Alphabet biased towards PEM syntax so the generator reaches the
        // interesting framing branches rather than failing at the first byte.
        fn pemish() -> impl Strategy<Value = Vec<u8>> {
            let atoms = prop_oneof![
                Just(b"-----BEGIN ".to_vec()),
                Just(b"-----END ".to_vec()),
                Just(b"-----".to_vec()),
                Just(b"-".to_vec()),
                Just(b"\n".to_vec()),
                Just(b"\r\n".to_vec()),
                Just(b"\n\n".to_vec()),
                Just(b" ".to_vec()),
                Just(b":".to_vec()),
                Just(b"=".to_vec()),
                Just(b"KEY".to_vec()),
                Just(b"AAAA".to_vec()),
                Just(b"QUJD".to_vec()),
                any::<u8>().prop_map(|b| vec![b]),
            ];
            prop::collection::vec(atoms, 0..40).prop_map(|v| v.concat())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4000))]

            #[test]
            fn agrees_with_pem_on_pem_like_input(input in pemish()) {
                assert_same_as_pem(&input);
            }

            #[test]
            fn agrees_with_pem_on_valid_blocks(
                tag in "[A-Z0-9 -]{1,30}",
                body in prop::collection::vec(any::<u8>(), 0..300),
            ) {
                let encoded = pem::encode(&pem::Pem::new(tag, body));
                assert_same_as_pem(encoded.as_bytes());
            }

            #[test]
            fn encode_matches_pem_encode(
                tag in "[A-Z0-9 +-]{1,40}",
                body in prop::collection::vec(any::<u8>(), 0..400),
            ) {
                let ours = encode(&tag, &body);
                prop_assert_eq!(&ours, &pem::encode(&pem::Pem::new(tag, body)));
                prop_assert_eq!(ours.len(), ours.capacity());
            }

            #[test]
            fn agrees_with_pem_on_arbitrary_bytes(input in prop::collection::vec(any::<u8>(), 0..200)) {
                assert_same_as_pem(&input);
            }
        }
    }
}
