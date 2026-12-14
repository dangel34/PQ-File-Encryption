//! Forward-error-correction sidecar for cold-storage resilience (`fec` feature).
//!
//! pqfile's AEAD authentication is all-or-nothing: a single flipped bit
//! anywhere in a chunk fails that chunk's tag and the file cannot be
//! decrypted past that point. That is correct behavior against tampering,
//! but it is also the failure mode for ordinary bit rot on optical media,
//! aging cloud storage, or a flaky transfer. This module adds an *opt-in*,
//! purely additive layer that has no interaction with authentication
//! semantics at all: it either restores the exact original bytes, or gives
//! up and leaves the (still tampered/corrupted) bytes for the normal AEAD
//! check to reject exactly as it would without this feature.
//!
//! **Not a wire-format change.** Parity is written to a separate sidecar
//! file (conventionally `<output>.pqf.fec`), computed as a post-pass over
//! the finished ciphertext's raw bytes - header and all - with no awareness
//! of `.pqf` structure at all. This is what makes it apply uniformly to
//! every format version (v2 through v11, single- or multi-recipient,
//! compressed or not) without any format-specific code here.
//!
//! # Sidecar version 2 (written since 4.5)
//!
//! The input is cut into stripes of up to `DATA_SHARDS` shards of
//! `SHARD_LEN` bytes (256 KiB). Each stripe gets `RECOVERY_SHARDS`
//! Reed-Solomon recovery shards (via `reed-solomon-simd`, an O(n log n)
//! erasure code), and every data and recovery shard gets a 4-byte BLAKE3
//! checksum. On repair, the checksums turn "some bytes are wrong somewhere"
//! into "these shards are missing", and any `RECOVERY_SHARDS` missing
//! shards per stripe can be rebuilt. That survives a 16 KiB burst (a bad
//! sector, a scratch, a torn write) or a truncated tail, which v1 could not.
//! Overhead is about 7.9% (6.25% recovery plus 1.6% checksums); a file
//! under 64 KiB pays up to 4 KiB more so it can still lose up to 16 shards.
//!
//! Layout: `HEADER` x3, then per stripe `data checksums (k x 4) | recovery
//! checksums (m x 4) | recovery shards (m x 256)`, where a full stripe has
//! k = 1024, m = 64 and a short final stripe gets
//! `max(ceil(k / 16), min(k, 16))` recovery shards. `HEADER` is 32 bytes: `MAGIC(4) |
//! VERSION=2(1) | ORIGINAL_LEN(8 LE) | SHARD_LEN(4 LE) | DATA_SHARDS(2 LE) |
//! RECOVERY_SHARDS(2 LE) | CHECKSUM_LEN(1) | RESERVED(2) = 0 |
//! BLAKE3(first 24 bytes)[..8]`. It is stored three times so a damaged copy
//! is skipped, and only the fixed parameters above are accepted.
//!
//! # Sidecar version 1 (read only)
//!
//! pqfile 4.4 and earlier wrote classical Reed-Solomon parity: 8 ECC bytes
//! per 128-byte block, correcting up to 4 bad bytes per block. Those
//! sidecars are still repaired, by the small decoder in `legacy_v1`.
//!
//! Nothing here is trusted: only shards that match their checksums are fed
//! to the decoder, and a wrong repair is impossible to miss because the
//! output still goes through the normal AEAD check.

use std::io::{self, Cursor, Read};
use std::panic::AssertUnwindSafe;

use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};

use crate::error::PqfileError;
use crate::io_util::fill_or_eof;

mod legacy_v1;

const SIDECAR_MAGIC: &[u8; 4] = b"PQFE";
const VERSION_1: u8 = 1;
const VERSION_2: u8 = 2;

/// Bytes per shard (must be even for `reed-solomon-simd`).
pub const SHARD_LEN: usize = 256;
/// Data shards in a full stripe.
pub const DATA_SHARDS: usize = 1024;
/// Recovery shards in a full stripe: any this many damaged shards per
/// stripe can be rebuilt.
pub const RECOVERY_SHARDS: usize = 64;
/// Floor on recovery shards for short stripes; see [`recovery_count`].
const MIN_RECOVERY_SHARDS: usize = 16;
const CHECKSUM_LEN: usize = 4;
const STRIPE_LEN: usize = SHARD_LEN * DATA_SHARDS;

const V2_HEADER_BODY_LEN: usize = 24;
const V2_HEADER_LEN: usize = V2_HEADER_BODY_LEN + 8;
const V2_HEADER_COPIES: usize = 3;
const V2_HEADERS_LEN: usize = V2_HEADER_LEN * V2_HEADER_COPIES;

/// Bytes read per call once the sidecar no longer covers the data.
const PASS_THROUGH_LEN: usize = 64 * 1024;

/// Recovery shards for a stripe of `k` data shards: 1 per 16, rounded up,
/// but never fewer than `min(k, MIN_RECOVERY_SHARDS)`. Without the floor a
/// small file (a few KiB, the common case for keys and notes) would get a
/// single recovery shard and could not survive two damaged spots. The floor
/// costs at most 4 KiB, and only for stripes under 64 KiB.
fn recovery_count(k: usize) -> usize {
    (k * RECOVERY_SHARDS)
        .div_ceil(DATA_SHARDS)
        .max(k.min(MIN_RECOVERY_SHARDS))
}

fn checksum(shard: &[u8]) -> [u8; CHECKSUM_LEN] {
    let h = blake3::hash(shard);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&h.as_bytes()[..CHECKSUM_LEN]);
    out
}

fn rs_error(e: reed_solomon_simd::Error) -> PqfileError {
    PqfileError::Io(io::Error::other(format!("FEC encoding failed: {e}")))
}

fn v2_header(original_len: u64) -> [u8; V2_HEADER_LEN] {
    let mut h = [0u8; V2_HEADER_LEN];
    h[..4].copy_from_slice(SIDECAR_MAGIC);
    h[4] = VERSION_2;
    h[5..13].copy_from_slice(&original_len.to_le_bytes());
    h[13..17].copy_from_slice(&(SHARD_LEN as u32).to_le_bytes());
    h[17..19].copy_from_slice(&(DATA_SHARDS as u16).to_le_bytes());
    h[19..21].copy_from_slice(&(RECOVERY_SHARDS as u16).to_le_bytes());
    h[21] = CHECKSUM_LEN as u8;
    // h[22..24]: reserved, zero.
    let check = blake3::hash(&h[..V2_HEADER_BODY_LEN]);
    h[V2_HEADER_BODY_LEN..].copy_from_slice(&check.as_bytes()[..8]);
    h
}

/// Generates a version 2 FEC sidecar for the byte stream read from
/// `reader`, typically a finished `.pqf` file read back once after a normal
/// encrypt. The input is streamed one 256 KiB stripe at a time; the sidecar
/// itself (about 8% of the input) is returned in memory.
pub fn generate_sidecar<R: Read>(reader: &mut R) -> Result<Vec<u8>, PqfileError> {
    let mut out = vec![0u8; V2_HEADERS_LEN]; // headers patched in at the end
    let mut stripe = vec![0u8; STRIPE_LEN];
    let mut encoder: Option<ReedSolomonEncoder> = None;
    let mut total_len: u64 = 0;
    loop {
        let n = fill_or_eof(reader, &mut stripe).map_err(PqfileError::Io)?;
        if n == 0 {
            break;
        }
        total_len += n as u64;
        let k = n.div_ceil(SHARD_LEN);
        let m = recovery_count(k);
        let padded = &mut stripe[..k * SHARD_LEN];
        padded[n..].fill(0);

        if let Some(enc) = encoder.as_mut() {
            enc.reset(k, m, SHARD_LEN).map_err(rs_error)?;
        } else {
            encoder = Some(ReedSolomonEncoder::new(k, m, SHARD_LEN).map_err(rs_error)?);
        }
        let enc = encoder.as_mut().expect("initialized above");

        out.reserve((k + m) * CHECKSUM_LEN + m * SHARD_LEN);
        for shard in padded.as_chunks::<SHARD_LEN>().0 {
            out.extend_from_slice(&checksum(shard));
            enc.add_original_shard(shard).map_err(rs_error)?;
        }
        let result = enc.encode().map_err(rs_error)?;
        for shard in result.recovery_iter() {
            out.extend_from_slice(&checksum(shard));
        }
        for shard in result.recovery_iter() {
            out.extend_from_slice(shard);
        }
        if n < STRIPE_LEN {
            break;
        }
    }
    let header = v2_header(total_len);
    for copy in out[..V2_HEADERS_LEN].as_chunks_mut::<V2_HEADER_LEN>().0 {
        copy.copy_from_slice(&header);
    }
    Ok(out)
}

/// Returns the `ORIGINAL_LEN` of the first intact v2 header copy in `head`,
/// `Ok(None)` if no copy is intact, or an error if an intact copy carries
/// parameters this version does not support.
fn parse_v2_headers(head: &[u8]) -> Result<Option<u64>, PqfileError> {
    for copy in head
        .as_chunks::<V2_HEADER_LEN>()
        .0
        .iter()
        .take(V2_HEADER_COPIES)
    {
        let (body, check) = copy.split_at(V2_HEADER_BODY_LEN);
        if body[..4] != *SIDECAR_MAGIC
            || body[4] != VERSION_2
            || blake3::hash(body).as_bytes()[..8] != *check
        {
            continue;
        }
        // The copy is intact, so these are what the writer chose, not rot.
        let expected = v2_header(0);
        if body[13..] != expected[13..V2_HEADER_BODY_LEN] {
            return Err(PqfileError::FecSidecarInvalid(
                "unsupported FEC sidecar parameters".to_string(),
            ));
        }
        return Ok(Some(u64::from_le_bytes(
            body[5..13].try_into().expect("8 bytes"),
        )));
    }
    Ok(None)
}

enum Format {
    V1,
    V2 {
        original_len: u64,
        consumed: u64,
        // `ReedSolomonDecoder` is not `UnwindSafe`, which would make
        // `FecRepairReader` lose the `UnwindSafe`/`RefUnwindSafe` impls it
        // had in 4.4.0 (a semver break). Asserting it is sound: `rebuild`
        // calls `reset` before every stripe, so a panic mid-decode leaves
        // nothing a later read could observe, and any output still has to
        // pass the downstream AEAD check.
        decoder: AssertUnwindSafe<Option<ReedSolomonDecoder>>,
        side: Vec<u8>,
    },
}

/// Wraps a raw ciphertext reader (`data`) and its FEC sidecar (`parity`),
/// transparently repairing the data as it is read, so whatever consumes
/// this `Read` (the normal decrypt/check/inspect path) never sees the
/// corruption. Repair happens *before* the AEAD check runs, not instead of
/// it.
///
/// Damage the sidecar cannot repair is passed through unchanged rather than
/// reported here: the normal downstream authentication then fails exactly
/// as it would without FEC. FEC only ever restores exact original bytes or
/// gets out of the way; it never masks a real tamper failure.
pub struct FecRepairReader<D, P> {
    data: D,
    parity: io::Chain<Cursor<Vec<u8>>, P>,
    format: Format,
    buf: Vec<u8>,
    buf_pos: usize,
    exhausted: bool,
}

impl<D: Read, P: Read> FecRepairReader<D, P> {
    /// Reads and checks the sidecar header from `parity` (version 1 or 2),
    /// then returns a reader ready to serve repaired bytes from `data`.
    pub fn new(data: D, mut parity: P) -> Result<Self, PqfileError> {
        let mut head = vec![0u8; V2_HEADERS_LEN];
        let got = fill_or_eof(&mut parity, &mut head).map_err(|e| {
            PqfileError::FecSidecarInvalid(format!("could not read sidecar header: {e}"))
        })?;
        head.truncate(got);

        let (format, header_len) = if let Some(original_len) = parse_v2_headers(&head)? {
            let format = Format::V2 {
                original_len,
                consumed: 0,
                decoder: AssertUnwindSafe(None),
                side: Vec::new(),
            };
            (format, V2_HEADERS_LEN.min(got))
        } else if got >= legacy_v1::HEADER_LEN
            && head[..4] == *SIDECAR_MAGIC
            && head[4] == VERSION_1
        {
            // A v1 header has no integrity check and its stored parameters
            // were only ever the fixed ones, so they are ignored rather than
            // trusted (one flipped bit could otherwise size a huge buffer).
            (Format::V1, legacy_v1::HEADER_LEN)
        } else if got < legacy_v1::HEADER_LEN {
            return Err(PqfileError::FecSidecarInvalid(
                "could not read sidecar header: file too short".to_string(),
            ));
        } else if head[..4] != *SIDECAR_MAGIC {
            return Err(PqfileError::FecSidecarInvalid(
                "not a pqfile FEC sidecar (bad magic)".to_string(),
            ));
        } else {
            return Err(PqfileError::FecSidecarInvalid(format!(
                "unsupported FEC sidecar version {}, or all header copies damaged",
                head[4]
            )));
        };

        // Bytes read past the header belong to the parity stream.
        let leftover = head.split_off(header_len);
        Ok(Self {
            data,
            parity: Cursor::new(leftover).chain(parity),
            format,
            buf: Vec::new(),
            buf_pos: 0,
            exhausted: false,
        })
    }

    /// Reads the next block into `self.buf`, repaired where possible.
    /// Leaves `self.buf` empty at end of stream.
    fn fill_next_block(&mut self) -> io::Result<()> {
        self.buf_pos = 0;
        match &mut self.format {
            Format::V1 => fill_v1(&mut self.data, &mut self.parity, &mut self.buf),
            Format::V2 {
                original_len,
                consumed,
                decoder,
                side,
            } => {
                if *consumed >= *original_len {
                    // Past what the sidecar covers: pass the rest through.
                    self.buf.resize(PASS_THROUGH_LEN, 0);
                    let n = fill_or_eof(&mut self.data, &mut self.buf)?;
                    self.buf.truncate(n);
                    return Ok(());
                }
                let stripe_len = (*original_len - *consumed).min(STRIPE_LEN as u64) as usize;
                let complete = fill_v2_stripe(
                    &mut self.data,
                    &mut self.parity,
                    stripe_len,
                    &mut self.buf,
                    side,
                    decoder,
                )?;
                if complete {
                    *consumed += stripe_len as u64;
                } else {
                    // The data ended early and could not be rebuilt. Emit
                    // what was read, then stop rather than repair later
                    // stripes into the wrong offsets.
                    *consumed = *original_len;
                    self.exhausted = true;
                }
                Ok(())
            }
        }
    }
}

/// One v1 block: up to 128 data bytes, corrected with the next 8 ECC bytes.
fn fill_v1<D: Read, P: Read>(data: &mut D, parity: &mut P, buf: &mut Vec<u8>) -> io::Result<()> {
    const BLOCK: usize = legacy_v1::DATA_BLOCK_LEN;
    const ECC: usize = legacy_v1::ECC_LEN;
    buf.clear();
    buf.resize(BLOCK + ECC, 0);
    let n = fill_or_eof(data, &mut buf[..BLOCK])?;
    if n > 0 {
        let ecc_n = fill_or_eof(parity, &mut buf[n..n + ECC])?;
        if ecc_n == ECC {
            // Leaves the block untouched if it is uncorrectable.
            legacy_v1::correct_block(&mut buf[..n + ECC]);
        }
        // A short sidecar has nothing to repair with: pass through as-is.
    }
    buf.truncate(n);
    Ok(())
}

/// Reads one v2 stripe of `stripe_len` bytes into `buf`, repairing it from
/// its sidecar section when needed. Returns whether `buf` holds the full
/// `stripe_len` bytes (as read or as rebuilt); if not, it holds the bytes
/// that were read, unchanged.
fn fill_v2_stripe<D: Read, P: Read>(
    data: &mut D,
    parity: &mut P,
    stripe_len: usize,
    buf: &mut Vec<u8>,
    side: &mut Vec<u8>,
    decoder: &mut Option<ReedSolomonDecoder>,
) -> io::Result<bool> {
    let k = stripe_len.div_ceil(SHARD_LEN);
    let m = recovery_count(k);

    buf.clear();
    buf.resize(k * SHARD_LEN, 0); // zero padding past the data, as encoded
    let n = fill_or_eof(data, &mut buf[..stripe_len])?;

    let ck_len = (k + m) * CHECKSUM_LEN;
    side.clear();
    side.resize(ck_len + m * SHARD_LEN, 0);
    let p = fill_or_eof(parity, side)?;

    // A checksum is only usable if the sidecar actually contained it.
    let stored_ck = |i: usize| -> Option<&[u8]> {
        let end = (i + 1) * CHECKSUM_LEN;
        (end <= p).then(|| &side[end - CHECKSUM_LEN..end])
    };
    let shard_ok = |i: usize, shard: &[u8]| stored_ck(i) == Some(&checksum(shard)[..]);

    let mut missing = Vec::new();
    for (i, shard) in buf.as_chunks::<SHARD_LEN>().0.iter().enumerate() {
        let shard_end = ((i + 1) * SHARD_LEN).min(stripe_len);
        if n < shard_end || !shard_ok(i, shard) {
            missing.push(i);
        }
    }
    if missing.is_empty() {
        buf.truncate(stripe_len);
        return Ok(true);
    }

    let recovery: Vec<(usize, &[u8])> = (0..m)
        .filter_map(|j| {
            let start = ck_len + j * SHARD_LEN;
            let shard = side
                .get(start..start + SHARD_LEN)
                .filter(|_| start + SHARD_LEN <= p)?;
            shard_ok(k + j, shard).then_some((j, shard))
        })
        .collect();

    let repaired =
        recovery.len() >= missing.len() && rebuild(k, m, buf, &missing, &recovery, decoder);
    if repaired {
        buf.truncate(stripe_len);
        Ok(true)
    } else {
        buf.truncate(n);
        Ok(n == stripe_len)
    }
}

/// Rebuilds the `missing` data shards of `buf` in place from the intact
/// ones and `recovery`. Returns `false`, with `buf` unchanged, if decoding
/// fails.
///
/// Every shard fed to the decoder passed its checksum. The rebuilt shards
/// are deliberately *not* checked against their stored checksums: a shard
/// is often missing precisely because its checksum entry is the damaged
/// byte, and rejecting a correct rebuild for that would only lose repairs.
/// The AEAD check downstream is what decides whether the result is right.
fn rebuild(
    k: usize,
    m: usize,
    buf: &mut [u8],
    missing: &[usize],
    recovery: &[(usize, &[u8])],
    decoder: &mut Option<ReedSolomonDecoder>,
) -> bool {
    if let Some(dec) = decoder.as_mut() {
        if dec.reset(k, m, SHARD_LEN).is_err() {
            return false;
        }
    } else {
        match ReedSolomonDecoder::new(k, m, SHARD_LEN) {
            Ok(dec) => *decoder = Some(dec),
            Err(_) => return false,
        }
    }
    let dec = decoder.as_mut().expect("initialized above");
    let mut next_missing = missing.iter().peekable();
    for (i, shard) in buf.as_chunks::<SHARD_LEN>().0.iter().enumerate() {
        if next_missing.peek() == Some(&&i) {
            next_missing.next();
        } else if dec.add_original_shard(i, shard).is_err() {
            return false;
        }
    }
    for &(j, shard) in recovery {
        if dec.add_recovery_shard(j, shard).is_err() {
            return false;
        }
    }
    let Ok(result) = dec.decode() else {
        return false;
    };
    // All or nothing: collect every rebuilt shard before writing any.
    let mut rebuilt = Vec::with_capacity(missing.len());
    for &i in missing {
        match result.restored_original(i) {
            Some(shard) => rebuilt.push((i, shard)),
            None => return false,
        }
    }
    for (i, shard) in rebuilt {
        buf[i * SHARD_LEN..(i + 1) * SHARD_LEN].copy_from_slice(shard);
    }
    true
}

impl<D: Read, P: Read> Read for FecRepairReader<D, P> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.buf_pos >= self.buf.len() {
            if self.exhausted {
                return Ok(0);
            }
            self.fill_next_block()?;
            if self.buf.is_empty() {
                self.exhausted = true;
                return Ok(0);
            }
        }
        let avail = &self.buf[self.buf_pos..];
        let take = avail.len().min(out.len());
        out[..take].copy_from_slice(&avail[..take]);
        self.buf_pos += take;
        Ok(take)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repair(data: &[u8], sidecar: &[u8]) -> Vec<u8> {
        let mut reader = FecRepairReader::new(data, sidecar).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    /// Deterministic, non-repeating test data.
    fn sample(len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 29) as u8)
            .collect()
    }

    /// Byte offset of recovery shard `j` of stripe 0 in a sidecar for an
    /// input of `len` bytes.
    fn recovery_offset(len: usize, j: usize) -> usize {
        let k = len.min(STRIPE_LEN).div_ceil(SHARD_LEN);
        let m = recovery_count(k);
        V2_HEADERS_LEN + (k + m) * CHECKSUM_LEN + j * SHARD_LEN
    }

    #[test]
    fn roundtrip_no_corruption() {
        for len in [1, 255, 256, 257, 5000, STRIPE_LEN, STRIPE_LEN * 2 + 12_345] {
            let original = sample(len);
            let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
            assert_eq!(repair(&original, &sidecar), original, "len {len}");
        }
    }

    #[test]
    fn overhead_is_about_eight_percent() {
        let original = sample(STRIPE_LEN * 4);
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let ratio = sidecar.len() as f64 / original.len() as f64;
        assert!((0.075..0.085).contains(&ratio), "ratio {ratio}");
    }

    #[test]
    fn repairs_a_16_kib_burst() {
        let original = sample(STRIPE_LEN * 2 + 777);
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut corrupted = original.clone();
        // 16 KiB aligned to shards touches exactly RECOVERY_SHARDS shards.
        let start = STRIPE_LEN + 40 * SHARD_LEN;
        for b in &mut corrupted[start..start + RECOVERY_SHARDS * SHARD_LEN] {
            *b ^= 0xA5;
        }
        assert_eq!(repair(&corrupted, &sidecar), original);
    }

    #[test]
    fn repairs_scattered_damage_in_data_and_sidecar() {
        let original = sample(STRIPE_LEN + 1000);
        let mut sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut corrupted = original.clone();
        // 60 data shards with one flipped byte each, plus 4 recovery shards.
        for s in 0..60 {
            corrupted[s * 17 * SHARD_LEN + 3] ^= 1;
        }
        for j in [0, 10, 20, 63] {
            sidecar[recovery_offset(original.len(), j) + 7] ^= 0x80;
        }
        assert_eq!(repair(&corrupted, &sidecar), original);
    }

    #[test]
    fn repairs_shard_whose_checksum_is_also_damaged() {
        // Regression (found by `random_shard_damage`): a damaged shard plus
        // its damaged checksum entry costs one shard, and must still repair.
        let original = sample(16_385);
        let mut sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut corrupted = original.clone();
        corrupted[0] ^= 1;
        corrupted[16_384] ^= 1;
        sidecar[V2_HEADERS_LEN] ^= 1; // checksum of data shard 0
        assert_eq!(repair(&corrupted, &sidecar), original);
    }

    #[test]
    fn passes_through_unchanged_beyond_capacity() {
        let original = sample(STRIPE_LEN);
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut corrupted = original.clone();
        for s in 0..=RECOVERY_SHARDS {
            corrupted[s * SHARD_LEN] ^= 0xFF;
        }
        assert_eq!(repair(&corrupted, &sidecar), corrupted);
    }

    #[test]
    fn restores_a_truncated_tail() {
        let original = sample(5000); // 20 shards, 16 recovery shards (floor)
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        assert_eq!(repair(&original[..1100], &sidecar), original); // 16 missing
                                                                   // Too much missing: the short data comes back unchanged.
        assert_eq!(repair(&original[..1000], &sidecar), &original[..1000]); // 17
    }

    #[test]
    fn truncated_middle_stripe_stops_instead_of_misplacing_data() {
        let original = sample(STRIPE_LEN * 3);
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let cut = &original[..STRIPE_LEN + 100];
        assert_eq!(repair(cut, &sidecar), cut);
    }

    #[test]
    fn extra_trailing_data_passes_through() {
        let original = sample(3000);
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut longer = original.clone();
        longer.extend_from_slice(&sample(PASS_THROUGH_LEN + 5));
        assert_eq!(repair(&longer, &sidecar), longer);
    }

    #[test]
    fn passes_through_when_sidecar_shorter_than_data() {
        let original = sample(STRIPE_LEN * 2);
        let sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut corrupted = original.clone();
        corrupted[STRIPE_LEN + 5] ^= 0xFF;
        // Keep stripe 0's section, drop most of stripe 1's.
        let short = &sidecar[..sidecar.len() / 2 + 100];
        assert_eq!(repair(&corrupted, short), corrupted);
    }

    #[test]
    fn survives_damaged_header_copies() {
        let original = sample(2000);
        let clean = generate_sidecar(&mut original.as_slice()).unwrap();
        let mut corrupted = original.clone();
        corrupted[100] ^= 0xFF;
        for damage in [
            &[4usize][..],
            &[0, V2_HEADER_LEN + 6],
            &[13, V2_HEADER_LEN + 30],
        ] {
            let mut sidecar = clean.clone();
            for &i in damage {
                sidecar[i] ^= 0x01;
            }
            assert_eq!(repair(&corrupted, &sidecar), original, "damage {damage:?}");
        }
        let mut all_bad = clean.clone();
        for c in 0..V2_HEADER_COPIES {
            all_bad[c * V2_HEADER_LEN + 9] ^= 0x01;
        }
        assert!(matches!(
            FecRepairReader::new(original.as_slice(), all_bad.as_slice()),
            Err(PqfileError::FecSidecarInvalid(_))
        ));
    }

    #[test]
    fn rejects_intact_header_with_other_parameters() {
        let mut h = v2_header(10);
        h[14] = 0x02; // SHARD_LEN 256 -> 512, with a valid checksum
        let check = blake3::hash(&h[..V2_HEADER_BODY_LEN]);
        h[V2_HEADER_BODY_LEN..].copy_from_slice(&check.as_bytes()[..8]);
        assert!(matches!(
            FecRepairReader::new(&[0u8; 10][..], &h[..]),
            Err(PqfileError::FecSidecarInvalid(_))
        ));
    }

    #[test]
    fn rejects_bad_sidecar_magic() {
        let original = sample(300);
        let mut sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
        for c in 0..V2_HEADER_COPIES {
            sidecar[c * V2_HEADER_LEN] ^= 0xFF;
        }
        assert!(matches!(
            FecRepairReader::new(original.as_slice(), sidecar.as_slice()),
            Err(PqfileError::FecSidecarInvalid(_))
        ));
    }

    #[test]
    fn empty_input_roundtrips() {
        let sidecar = generate_sidecar(&mut &[][..]).unwrap();
        assert_eq!(sidecar.len(), V2_HEADERS_LEN);
        assert!(repair(&[], &sidecar).is_empty());
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            /// An intact header followed by garbage never panics, never
            /// allocates past one stripe, and never shortens the data.
            #[test]
            fn garbage_sidecar_body(
                claimed_len in 0u64..(3 * STRIPE_LEN as u64),
                data_len in 0usize..(STRIPE_LEN + 5000),
                body in prop::collection::vec(any::<u8>(), 0..40_000),
            ) {
                let mut sidecar = Vec::new();
                for _ in 0..V2_HEADER_COPIES {
                    sidecar.extend_from_slice(&v2_header(claimed_len));
                }
                sidecar.extend_from_slice(&body);
                let data = sample(data_len);
                let out = repair(&data, &sidecar);
                // Garbage parity can only ever fail to verify, so the data
                // comes back as it was read (possibly cut where a stripe
                // was short), never altered.
                prop_assert!(data.starts_with(&out) || out.starts_with(&data));
                prop_assert!(out.len() >= data_len.min(claimed_len as usize));
            }

            /// Damage to at most `m` distinct shards of a stripe (data or
            /// recovery, any bytes) is always repaired; heavier damage
            /// either repairs or leaves the data exactly as it was read.
            #[test]
            fn random_shard_damage(
                len in 1usize..(STRIPE_LEN + 9000),
                hits in prop::collection::vec((any::<prop::sample::Index>(), any::<prop::sample::Index>(), 1u8..=255), 0..120),
                in_sidecar in prop::collection::vec(any::<bool>(), 120),
            ) {
                let original = sample(len);
                let mut sidecar = generate_sidecar(&mut original.as_slice()).unwrap();
                let mut corrupted = original.clone();
                let body = V2_HEADERS_LEN..sidecar.len();
                let mut per_stripe = std::collections::HashMap::<usize, std::collections::HashSet<(bool, usize)>>::new();
                for ((a, b, flip), side) in hits.into_iter().zip(in_sidecar) {
                    if side {
                        let i = body.start + a.index(body.len());
                        sidecar[i] ^= flip;
                        // Attribute sidecar damage to the stripe whose section holds it.
                        let mut off = V2_HEADERS_LEN;
                        let mut stripe = 0;
                        let mut left = len;
                        loop {
                            let k = left.min(STRIPE_LEN).div_ceil(SHARD_LEN);
                            let m = recovery_count(k);
                            let sec = (k + m) * CHECKSUM_LEN + m * SHARD_LEN;
                            if i < off + sec {
                                let rel = i - off;
                                // A damaged checksum costs one shard, as does a damaged recovery shard.
                                let shard = if rel < (k + m) * CHECKSUM_LEN { rel / CHECKSUM_LEN } else { k + (rel - (k + m) * CHECKSUM_LEN) / SHARD_LEN };
                                per_stripe.entry(stripe).or_default().insert((true, shard));
                                break;
                            }
                            off += sec;
                            stripe += 1;
                            left -= left.min(STRIPE_LEN);
                        }
                    } else {
                        let i = b.index(len);
                        corrupted[i] ^= flip;
                        per_stripe.entry(i / STRIPE_LEN).or_default().insert((true, (i % STRIPE_LEN) / SHARD_LEN));
                    }
                }
                let out = repair(&corrupted, &sidecar);
                let within_budget = per_stripe.iter().all(|(&stripe, shards)| {
                    let k = (len - stripe * STRIPE_LEN).min(STRIPE_LEN).div_ceil(SHARD_LEN);
                    shards.len() <= recovery_count(k)
                });
                if within_budget {
                    prop_assert!(out == original);
                } else {
                    // Per stripe: either repaired or passed through unchanged.
                    prop_assert_eq!(out.len(), len);
                    for (o, (a, c)) in out.chunks(STRIPE_LEN).zip(original.chunks(STRIPE_LEN).zip(corrupted.chunks(STRIPE_LEN))) {
                        prop_assert!(o == a || o == c);
                    }
                }
            }
        }
    }

    // --- Version 1 sidecars (read only) ---

    fn v1_sidecar(data: &[u8]) -> Vec<u8> {
        let mut out = SIDECAR_MAGIC.to_vec();
        out.push(VERSION_1);
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.push(legacy_v1::ECC_LEN as u8);
        out.extend_from_slice(&(legacy_v1::DATA_BLOCK_LEN as u32).to_le_bytes());
        for block in data.chunks(legacy_v1::DATA_BLOCK_LEN) {
            out.extend_from_slice(&legacy_v1::ecc(block));
        }
        out
    }

    /// The v1 sidecar this module builds matches, byte for byte, what
    /// pqfile 4.4 wrote with the `reed-solomon` 0.2.1 crate (digest frozen
    /// from that crate before it was removed).
    #[test]
    fn frozen_v1_sidecar_matches_old_crate() {
        let input: Vec<u8> = (0u32..10_000)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let side = v1_sidecar(&input);
        assert_eq!(side.len(), 650);
        assert_eq!(
            blake3::hash(&side).to_hex().as_str(),
            "aefe4f4bfec661f3bac710a79632e78d1d29a19658bc3dc60f8c6dadd28bb1dd"
        );
    }

    #[test]
    fn v1_corrects_bounded_corruption_per_block() {
        let original = sample(legacy_v1::DATA_BLOCK_LEN * 3 + 11);
        let sidecar = v1_sidecar(&original);
        let mut corrupted = original.clone();
        for i in [0, 10, 50, 100, 130, 200, 390] {
            corrupted[i] ^= 0xFF;
        }
        assert_eq!(repair(&corrupted, &sidecar), original);
    }

    #[test]
    fn v1_passes_through_uncorrectable_and_short_sidecar() {
        let original = sample(legacy_v1::DATA_BLOCK_LEN * 2);
        let sidecar = v1_sidecar(&original);
        let mut corrupted = original.clone();
        for i in [0, 10, 20, 30, 40] {
            corrupted[i] ^= 0xFF;
        }
        assert_eq!(repair(&corrupted, &sidecar), corrupted);

        let mut corrupted = original.clone();
        corrupted[legacy_v1::DATA_BLOCK_LEN + 5] ^= 0xFF;
        let short = &sidecar[..sidecar.len() - legacy_v1::ECC_LEN];
        assert_eq!(repair(&corrupted, short), corrupted);
    }

    #[test]
    fn v1_header_parameters_are_ignored_not_trusted() {
        let original = sample(legacy_v1::DATA_BLOCK_LEN * 3 + 11);
        let clean = v1_sidecar(&original);
        let mut corrupted = original.clone();
        corrupted[5] ^= 0xFF;
        for patch in [(13usize, 0xFFu8), (14, 0x2C), (15, 0x01), (17, 0x80)] {
            let mut sidecar = clean.clone();
            sidecar[patch.0] = patch.1;
            assert_eq!(repair(&corrupted, &sidecar), original, "patch {patch:?}");
        }
    }

    #[test]
    fn v1_empty_input_roundtrips() {
        assert!(repair(&[], &v1_sidecar(&[])).is_empty());
    }
}
