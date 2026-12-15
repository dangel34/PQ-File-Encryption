/// Read the header of any `.pqf` file without decrypting the payload.
///
/// This is the stable API for programmatically inspecting `.pqf` files.
/// It replaces direct use of the internal header-parsing methods.
use std::io::Read;

use crate::error::PqfileError;
use crate::format::{
    version_layout, PqfHeader, PqfHeaderV10, PqfHeaderV4, PqfHeaderV7, PqfHeaderV8, NONCE_LEN,
    VERSION, VERSION_AUTH_BIT, VERSION_V10, VERSION_V3, VERSION_V4, VERSION_V5, VERSION_V6,
    VERSION_V7, VERSION_V8, VERSION_V9,
};

/// KEM variant information for a single recipient slot.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct RecipientInfo {
    /// KEM variant identifier for this slot (e.g. 512, 768, 1024, or 0x0301 for hybrid).
    pub kem_variant: u16,
}

/// Parsed header information from a `.pqf` file.
///
/// Returned by [`inspect_stream`]. The enum is `#[non_exhaustive]` - new format
/// versions may add variants in future releases.
///
/// The named fields of the existing variants (`Single`, `Multi`, `AnonMulti`,
/// `AnonMultiV8`) are considered **stable**: new format versions will always
/// introduce new enum variants rather than new fields on existing variants.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum PqfHeaderInfo {
    /// Single-recipient formats: v2 (whole-file AEAD), v3 (chunked stream),
    /// v5 (configurable chunk size), v6 (compress-then-encrypt).
    Single {
        /// Format version byte as stored on disk. May carry
        /// [`crate::format::VERSION_AUTH_BIT`] (e.g. `0x83` = v3 layout with an
        /// authenticated header); mask with [`crate::format::version_layout`] to
        /// compare against the `VERSION_*` constants.
        version: u8,
        /// KEM variant identifier (512, 768, 1024, or 0x0301 for hybrid).
        kem_variant: u16,
        /// Per-file base nonce (12 bytes).
        nonce: [u8; NONCE_LEN],
        /// Uncompressed plaintext size in bytes (informational; not trusted for allocation).
        original_size: u64,
        /// Chunk size for streaming. Equal to `CHUNK_SIZE` (65536) for v2/v3; stored
        /// in the header for v5/v6.
        chunk_size: u32,
        /// Compression algorithm byte. `0x00` = none; `0x01` = zstd. Always `0x00` for
        /// v2, v3, and v5.
        compression_algo: u8,
    },
    /// Multi-recipient format (v4): each recipient slot has its own KEM ciphertext and
    /// AES-GCM-wrapped session key. Entry order matches the order supplied during encryption.
    Multi {
        /// Ordered list of recipient slots.
        recipients: Vec<RecipientInfo>,
        /// Base nonce for the STREAM payload.
        nonce: [u8; NONCE_LEN],
        /// Uncompressed plaintext size in bytes.
        original_size: u64,
    },
    /// Anonymous multi-recipient format (v7): all KEM ciphertexts are padded to a uniform
    /// size and entries are written in a randomised order. KEM variant is still visible
    /// per slot (read-only; pqfile 4.0+ always writes v8 for new anonymous files).
    AnonMulti {
        /// Recipient slots in the (shuffled) order they appear on disk.
        recipients: Vec<RecipientInfo>,
        /// Base nonce for the STREAM payload.
        nonce: [u8; NONCE_LEN],
        /// Uncompressed plaintext size in bytes.
        original_size: u64,
    },
    /// Variant-blind anonymous multi-recipient format (v8/v9): all slots are a uniform
    /// 1616-byte entry with no KEM variant field. Only the slot count is observable.
    /// v9 additionally pads the count to the next power of two with random dummy slots.
    AnonMultiV8 {
        /// Format version byte: `0x08` for standard or `0x09` for padded, possibly
        /// with [`crate::format::VERSION_AUTH_BIT`] set (mask with
        /// [`crate::format::version_layout`] before comparing).
        version: u8,
        /// Number of recipient slots (includes dummy slots in v9).
        slot_count: usize,
        /// Base nonce for the STREAM payload.
        nonce: [u8; NONCE_LEN],
        /// Uncompressed plaintext size in bytes.
        original_size: u64,
    },
    /// Passphrase-only format (v10): no key pair; the session key is derived from a
    /// passphrase (and optional keyfile second factor) via Argon2id.
    Passphrase {
        /// Format version byte as stored on disk (`0x0A`, possibly with
        /// [`crate::format::VERSION_AUTH_BIT`] set).
        version: u8,
        /// Argon2id memory cost in KiB.
        m_kib: u32,
        /// Argon2id time cost (iterations).
        t_cost: u32,
        /// Argon2id parallelism (lanes).
        p_cost: u32,
        /// Feature flag bits: bit 0 set means a keyfile second factor is required.
        flags: u8,
        /// Per-file base nonce (12 bytes).
        nonce: [u8; NONCE_LEN],
        /// Uncompressed plaintext size in bytes.
        original_size: u64,
    },
    /// Time-locked format (v11, `tlock` feature): no key pair; the session key is
    /// wrapped so it cannot be recovered before a drand beacon round fires.
    #[cfg(feature = "tlock")]
    TimeLocked {
        /// drand chain identifier the `round` is relative to.
        chain_hash: [u8; crate::format::TLOCK_CHAIN_HASH_LEN],
        /// Target beacon round; the file cannot be decrypted before this round fires.
        round: u64,
        /// Per-file base nonce (12 bytes).
        nonce: [u8; NONCE_LEN],
        /// Uncompressed plaintext size in bytes.
        original_size: u64,
    },
}

/// Read and parse the header of a `.pqf` stream without decrypting the payload.
///
/// Consumes only the header bytes from `reader`; the remaining bytes are the
/// encrypted payload and are left unconsumed.
///
/// Returns `Err(InvalidMagic)` if the stream does not start with `PQFL`.
/// Returns `Err(UnsupportedVersion)` for an unrecognised version byte.
/// Returns `Err(UnsupportedKem)` if a recipient entry uses an unrecognised KEM variant.
#[must_use = "inspect result must be used"]
pub fn inspect_stream<R: Read>(reader: &mut R) -> Result<PqfHeaderInfo, PqfileError> {
    let version = PqfHeader::read_magic_version(reader)?;
    // v2 has no authenticated-header variant.
    if version == VERSION | VERSION_AUTH_BIT {
        return Err(PqfileError::UnsupportedVersion(version));
    }
    match version_layout(version) {
        VERSION | VERSION_V3 | VERSION_V5 | VERSION_V6 => {
            let h = PqfHeader::read_body(reader, version)?;
            Ok(PqfHeaderInfo::Single {
                version: h.version,
                kem_variant: h.kem_variant,
                nonce: h.nonce,
                original_size: h.original_size,
                chunk_size: h.chunk_size,
                compression_algo: h.compression_algo,
            })
        }
        VERSION_V4 => {
            let h = PqfHeaderV4::read_body(reader)?;
            Ok(PqfHeaderInfo::Multi {
                recipients: h
                    .recipients
                    .iter()
                    .map(|r| RecipientInfo {
                        kem_variant: r.kem_variant,
                    })
                    .collect(),
                nonce: h.nonce,
                original_size: h.original_size,
            })
        }
        VERSION_V7 => {
            let h = PqfHeaderV7::read_body(reader)?;
            Ok(PqfHeaderInfo::AnonMulti {
                recipients: h
                    .recipients
                    .iter()
                    .map(|r| RecipientInfo {
                        kem_variant: r.kem_variant,
                    })
                    .collect(),
                nonce: h.nonce,
                original_size: h.original_size,
            })
        }
        // v9 uses the same wire format as v8; only the version byte differs.
        VERSION_V8 | VERSION_V9 => {
            let h = PqfHeaderV8::read_body(reader)?;
            Ok(PqfHeaderInfo::AnonMultiV8 {
                version,
                slot_count: h.recipients.len(),
                nonce: h.nonce,
                original_size: h.original_size,
            })
        }
        VERSION_V10 => {
            let h = PqfHeaderV10::read_body(reader)?;
            Ok(PqfHeaderInfo::Passphrase {
                version,
                m_kib: h.m_kib,
                t_cost: h.t_cost,
                p_cost: h.p_cost,
                flags: h.flags,
                nonce: h.nonce,
                original_size: h.original_size,
            })
        }
        #[cfg(feature = "tlock")]
        crate::format::VERSION_TLOCK => {
            let h = crate::format::PqfHeaderTlock::read_body(reader)?;
            Ok(PqfHeaderInfo::TimeLocked {
                chain_hash: h.chain_hash,
                round: h.round,
                nonce: h.nonce,
                original_size: h.original_size,
            })
        }
        _ => Err(PqfileError::UnsupportedVersion(version)),
    }
}

// ── Human-readable header description ─────────────────────────────────────────

/// How a renderer should present a [`HeaderField`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSeverity {
    /// Neutral information.
    Info,
    /// A health check that passed.
    Good,
    /// Something the user should act on or be aware of (a distrusted
    /// algorithm, a KDF cost above the default decrypt ceiling, no recipient
    /// anonymity).
    Warning,
}

/// Which part of a header description a [`HeaderField`] belongs to.
///
/// Mirrors the sections a renderer typically shows: a summary of the file,
/// a list of health checks, then raw values (version byte, nonce, per-slot
/// detail) for the curious.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldGroup {
    /// What the file is: format, KEM, sizes, KDF parameters.
    Summary,
    /// Health checks: header validity, recipient anonymity, distrust.
    Check,
    /// Raw header values.
    Raw,
}

/// One labelled line of a `.pqf` header description, produced by
/// [`describe`].
///
/// `key` is a stable machine-readable identifier (snake_case; the same field
/// names `pqfile inspect --json` uses where one exists), suitable for JSON
/// output. `label` and `value` are display text and may change wording
/// between releases. A key can repeat (one `recipient` field per slot, one
/// `distrust_warning` per distrusted algorithm).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderField {
    /// Stable machine-readable identifier, e.g. `"original_size"`.
    pub key: &'static str,
    /// Display label, e.g. `"Original size"`.
    pub label: String,
    /// Display value, e.g. `"1048576 bytes"`.
    pub value: String,
    /// Optional extra explanation, e.g. what to do about a warning.
    pub note: Option<String>,
    /// How the field should be presented.
    pub severity: FieldSeverity,
    /// Which section the field belongs to.
    pub group: FieldGroup,
}

impl HeaderField {
    fn new(key: &'static str, label: impl Into<String>, value: impl Into<String>) -> Self {
        HeaderField {
            key,
            label: label.into(),
            value: value.into(),
            note: None,
            severity: FieldSeverity::Info,
            group: FieldGroup::Summary,
        }
    }

    fn raw(mut self) -> Self {
        self.group = FieldGroup::Raw;
        self
    }

    fn check(mut self, severity: FieldSeverity) -> Self {
        self.group = FieldGroup::Check;
        self.severity = severity;
        self
    }

    fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

/// Display name for a KEM variant identifier, e.g. `"ML-KEM-768"`, or
/// `"unknown"`. The same names `pqfile inspect` and the GUI show.
pub fn kem_variant_name(kem_variant: u16) -> &'static str {
    use crate::format::{
        KEM_VARIANT_1024, KEM_VARIANT_512, KEM_VARIANT_768, KEM_VARIANT_HYBRID_768,
        KEM_VARIANT_XWING,
    };
    match kem_variant {
        KEM_VARIANT_512 => "ML-KEM-512",
        KEM_VARIANT_768 => "ML-KEM-768",
        KEM_VARIANT_1024 => "ML-KEM-1024",
        KEM_VARIANT_HYBRID_768 => "Hybrid X25519+ML-KEM-768",
        KEM_VARIANT_XWING => "X-Wing (ML-KEM-768 + X25519)",
        _ => "unknown",
    }
}

/// Describes a parsed `.pqf` header as an ordered list of labelled fields,
/// for `inspect`/`doctor`-style displays. Renderers iterate the list,
/// grouping by [`HeaderField::group`] and styling by
/// [`HeaderField::severity`].
///
/// The `Multi`, `AnonMulti` and `TimeLocked` variants of [`PqfHeaderInfo`]
/// do not carry the on-disk version byte, so for them this reports the
/// layout's base version and "unknown" header authentication. Use
/// [`describe_with_raw_version`] with the file's fifth byte to get both
/// right for every variant.
///
/// ```
/// use pqfile::inspect::{describe, inspect_stream, FieldGroup};
/// # let (pk, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
/// # let mut file = Vec::new();
/// # pqfile::encrypt::encrypt_stream(&pk, 2, pqfile::CHUNK_SIZE, &mut &b"hi"[..], &mut file).unwrap();
/// let info = inspect_stream(&mut file.as_slice())?;
/// for f in describe(&info).iter().filter(|f| f.group == FieldGroup::Summary) {
///     println!("{:<16} {}", f.label, f.value);
/// }
/// # Ok::<(), pqfile::PqfileError>(())
/// ```
pub fn describe(info: &PqfHeaderInfo) -> Vec<HeaderField> {
    describe_inner(info, None)
}

/// [`describe`], with the raw on-disk version byte (offset 4 of the file,
/// right after the `PQFL` magic) supplied by the caller so the version and
/// header-authentication fields are exact for every variant. For variants
/// that carry their own version byte, `raw_version` is ignored in favour of
/// it.
pub fn describe_with_raw_version(info: &PqfHeaderInfo, raw_version: u8) -> Vec<HeaderField> {
    describe_inner(info, Some(raw_version))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn distrust_field(kem_variant: u16) -> Option<HeaderField> {
    let entry = crate::distrust::check_kem_variant(kem_variant)?;
    let name = crate::distrust::kem_variant_algorithm_name(kem_variant)
        .unwrap_or_else(|| kem_variant_name(kem_variant));
    Some(
        HeaderField::new(
            "distrust_warning",
            "Algorithm",
            format!(
                "{name} has been distrusted since {}: {}",
                entry.since, entry.reason
            ),
        )
        .check(FieldSeverity::Warning)
        .note("re-encrypt to a key of a trusted algorithm"),
    )
}

fn describe_inner(info: &PqfHeaderInfo, raw_version: Option<u8>) -> Vec<HeaderField> {
    use crate::format::{is_header_authenticated, COMPRESSION_NONE, COMPRESSION_ZSTD};
    use crate::passphrase::{ARGON2_M_COST, ARGON2_P_COST, ARGON2_T_COST};

    // (version byte, whether it is the real on-disk byte)
    let (version, exact) = match info {
        PqfHeaderInfo::Single { version, .. }
        | PqfHeaderInfo::AnonMultiV8 { version, .. }
        | PqfHeaderInfo::Passphrase { version, .. } => (*version, true),
        PqfHeaderInfo::Multi { .. } => (raw_version.unwrap_or(VERSION_V4), raw_version.is_some()),
        PqfHeaderInfo::AnonMulti { .. } => {
            (raw_version.unwrap_or(VERSION_V7), raw_version.is_some())
        }
        #[cfg(feature = "tlock")]
        PqfHeaderInfo::TimeLocked { .. } => (
            raw_version.unwrap_or(crate::format::VERSION_TLOCK),
            raw_version.is_some(),
        ),
    };
    let layout = version_layout(version);

    let format_label = match info {
        PqfHeaderInfo::Single { .. } => match layout {
            VERSION => "v2 (single-recipient)",
            VERSION_V3 => "v3 (streaming)",
            VERSION_V5 => "v5 (configurable chunk)",
            VERSION_V6 => "v6 (compressed)",
            _ => "unknown single-recipient version",
        },
        PqfHeaderInfo::Multi { .. } => "v4 (multi-recipient)",
        PqfHeaderInfo::AnonMulti { .. } => "v7 (anonymous multi-recipient, legacy)",
        PqfHeaderInfo::AnonMultiV8 { .. } if layout == VERSION_V9 => {
            "v9 (padded anonymous multi-recipient)"
        }
        PqfHeaderInfo::AnonMultiV8 { .. } => "v8 (anonymous multi-recipient)",
        PqfHeaderInfo::Passphrase { .. } => "v10 (passphrase-only)",
        #[cfg(feature = "tlock")]
        PqfHeaderInfo::TimeLocked { .. } => "v11 (time-locked)",
    };

    let mut summary = vec![HeaderField::new("format", "Format", format_label)];
    let auth = if !exact {
        HeaderField::new("header_authenticated", "Auth. header", "unknown")
            .note("version byte not supplied; see describe_with_raw_version")
    } else if is_header_authenticated(version) {
        HeaderField::new("header_authenticated", "Auth. header", "yes")
    } else {
        HeaderField::new("header_authenticated", "Auth. header", "no").note(
            "legacy header: written before pqfile bound every header field into the \
             key commitment",
        )
    };
    summary.push(auth);

    let mut checks =
        vec![HeaderField::new("header_valid", "Header validity", "OK").check(FieldSeverity::Good)];
    let mut raw = vec![
        HeaderField::new("magic", "Magic", "PQFL").raw(),
        HeaderField::new("version", "Version (hex)", format!("{version:#04x}")).raw(),
    ];

    let (nonce, original_size) = match info {
        PqfHeaderInfo::Single {
            kem_variant,
            nonce,
            original_size,
            chunk_size,
            compression_algo,
            ..
        } => {
            summary.push(HeaderField::new(
                "kem_variant_name",
                "KEM",
                kem_variant_name(*kem_variant),
            ));
            if layout == VERSION_V5 || layout == VERSION_V6 {
                summary.push(HeaderField::new(
                    "chunk_size",
                    "Chunk size",
                    format!("{chunk_size} bytes"),
                ));
            }
            if layout == VERSION_V6 {
                let algo = match *compression_algo {
                    COMPRESSION_NONE => "none",
                    COMPRESSION_ZSTD => "zstd",
                    _ => "unknown",
                };
                summary.push(HeaderField::new("compression", "Compression", algo));
            }
            checks.push(
                HeaderField::new("recipients", "Recipients", "single").check(FieldSeverity::Info),
            );
            checks.extend(distrust_field(*kem_variant));
            raw.push(HeaderField::new("kem_variant", "KEM variant", kem_variant.to_string()).raw());
            (nonce, *original_size)
        }
        PqfHeaderInfo::Multi {
            recipients,
            nonce,
            original_size,
        }
        | PqfHeaderInfo::AnonMulti {
            recipients,
            nonce,
            original_size,
        } => {
            let anonymous = matches!(info, PqfHeaderInfo::AnonMulti { .. });
            let (key, label) = if anonymous {
                ("slot_count", "Slots")
            } else {
                ("recipient_count", "Recipients")
            };
            summary.push(HeaderField::new(key, label, recipients.len().to_string()));
            checks.push(if anonymous {
                HeaderField::new("recipient_anonymity", "Recipient anonymity", "v7 anonymous")
                    .check(FieldSeverity::Good)
                    .note("slot order is shuffled, but each slot's KEM variant is visible")
            } else {
                HeaderField::new("recipient_anonymity", "Recipient anonymity", "none")
                    .check(FieldSeverity::Warning)
                    .note("re-encrypt with anonymous recipients to hide recipient key types")
            });
            let mut seen = Vec::new();
            for r in recipients {
                if !seen.contains(&r.kem_variant) {
                    seen.push(r.kem_variant);
                    checks.extend(distrust_field(r.kem_variant));
                }
            }
            for (i, r) in recipients.iter().enumerate() {
                raw.push(
                    HeaderField::new(
                        "recipient",
                        format!("Slot {i} KEM"),
                        kem_variant_name(r.kem_variant),
                    )
                    .raw()
                    .note(format!("variant {}", r.kem_variant)),
                );
            }
            (nonce, *original_size)
        }
        PqfHeaderInfo::AnonMultiV8 {
            slot_count,
            nonce,
            original_size,
            ..
        } => {
            summary.push(
                HeaderField::new("slot_count", "Slots", slot_count.to_string())
                    .note("key types hidden"),
            );
            let detail = if layout == VERSION_V9 {
                "full (variant-blind + count-padded)"
            } else {
                "strong (variant-blind)"
            };
            checks.push(
                HeaderField::new("recipient_anonymity", "Recipient anonymity", detail)
                    .check(FieldSeverity::Good),
            );
            (nonce, *original_size)
        }
        PqfHeaderInfo::Passphrase {
            m_kib,
            t_cost,
            p_cost,
            flags,
            nonce,
            original_size,
            ..
        } => {
            use crate::format::{V10_FLAG_FIDO2, V10_FLAG_KEYFILE, V10_FLAG_WEBAUTHN_PRF};
            summary.push(HeaderField::new(
                "kdf",
                "Argon2id",
                format!("m={m_kib} KiB, t={t_cost}, p={p_cost}"),
            ));
            // List every factor bit set: encryption sets at most one, but a
            // crafted header could set several and should not hide any.
            let factors: Vec<&str> = [
                (V10_FLAG_KEYFILE, "keyfile"),
                (V10_FLAG_FIDO2, "FIDO2 token"),
                (V10_FLAG_WEBAUTHN_PRF, "WebAuthn PRF"),
            ]
            .iter()
            .filter(|(bit, _)| flags & bit != 0)
            .map(|&(_, name)| name)
            .collect();
            let factor = if factors.is_empty() {
                "none".to_owned()
            } else {
                factors.join(" + ")
            };
            summary.push(HeaderField::new("second_factor", "Second factor", factor));
            checks.push(
                HeaderField::new("recipients", "Recipients", "passphrase (no key pair)")
                    .check(FieldSeverity::Info),
            );
            if *p_cost > ARGON2_P_COST {
                checks.push(
                    HeaderField::new(
                        "kdf_limit",
                        "KDF cost",
                        format!(
                            "parallelism p={p_cost} exceeds the fixed ceiling p={ARGON2_P_COST}"
                        ),
                    )
                    .check(FieldSeverity::Warning)
                    .note("pqfile refuses to decrypt this file"),
                );
            } else if *m_kib > ARGON2_M_COST || *t_cost > ARGON2_T_COST {
                checks.push(
                    HeaderField::new(
                        "kdf_limit",
                        "KDF cost",
                        format!(
                            "above the default decrypt ceiling (m={ARGON2_M_COST} KiB, t={ARGON2_T_COST})"
                        ),
                    )
                    .check(FieldSeverity::Warning)
                    .note(format!(
                        "decrypting needs a raised ceiling, e.g. --max-kdf-mem {m_kib} --max-kdf-time {t_cost}"
                    )),
                );
            }
            raw.push(HeaderField::new("flags", "Flags", format!("{flags:#04x}")).raw());
            (nonce, *original_size)
        }
        #[cfg(feature = "tlock")]
        PqfHeaderInfo::TimeLocked {
            chain_hash,
            round,
            nonce,
            original_size,
        } => {
            summary.push(
                HeaderField::new("round", "Round", round.to_string())
                    .note("cannot be decrypted before this drand round is published"),
            );
            checks.push(
                HeaderField::new("recipients", "Recipients", "time-locked (no key pair)")
                    .check(FieldSeverity::Info),
            );
            raw.push(HeaderField::new("chain_hash", "Chain hash", hex(chain_hash)).raw());
            (nonce, *original_size)
        }
    };
    summary.push(HeaderField::new(
        "original_size",
        "Original size",
        format!("{original_size} bytes"),
    ));
    raw.push(HeaderField::new("nonce", "Nonce", hex(nonce)).raw());

    summary.extend(checks);
    summary.extend(raw);
    summary
}

#[cfg(test)]
mod describe_tests {
    use super::*;
    use crate::format::{VERSION_AUTH_BIT, VERSION_V3};

    fn field<'a>(fields: &'a [HeaderField], key: &str) -> &'a HeaderField {
        fields
            .iter()
            .find(|f| f.key == key)
            .unwrap_or_else(|| panic!("no field {key}: {fields:#?}"))
    }

    fn single(version: u8, kem_variant: u16) -> PqfHeaderInfo {
        PqfHeaderInfo::Single {
            version,
            kem_variant,
            nonce: [0xab; NONCE_LEN],
            original_size: 42,
            chunk_size: 4096,
            compression_algo: crate::format::COMPRESSION_ZSTD,
        }
    }

    #[test]
    fn single_v3_fields_and_order() {
        let f = describe(&single(VERSION_V3 | VERSION_AUTH_BIT, 768));
        assert_eq!(field(&f, "format").value, "v3 (streaming)");
        assert_eq!(field(&f, "header_authenticated").value, "yes");
        assert_eq!(field(&f, "kem_variant_name").value, "ML-KEM-768");
        assert_eq!(field(&f, "original_size").value, "42 bytes");
        assert_eq!(field(&f, "version").value, "0x83");
        assert_eq!(field(&f, "nonce").value, "ab".repeat(NONCE_LEN));
        // v3 has a fixed chunk size and no compression byte.
        assert!(f
            .iter()
            .all(|x| x.key != "chunk_size" && x.key != "compression"));
        // Groups come out in Summary, Check, Raw order.
        let groups: Vec<_> = f.iter().map(|x| x.group).collect();
        let mut sorted = groups.clone();
        sorted.sort_by_key(|g| match g {
            FieldGroup::Summary => 0,
            FieldGroup::Check => 1,
            FieldGroup::Raw => 2,
        });
        assert_eq!(groups, sorted);
    }

    #[test]
    fn single_v6_shows_chunk_size_and_compression_and_legacy_note() {
        let f = describe(&single(VERSION_V6, 1024));
        assert_eq!(field(&f, "chunk_size").value, "4096 bytes");
        assert_eq!(field(&f, "compression").value, "zstd");
        let auth = field(&f, "header_authenticated");
        assert_eq!(auth.value, "no");
        assert!(auth.note.is_some());
    }

    #[test]
    fn multi_needs_raw_version_for_auth_and_warns_on_anonymity() {
        let info = PqfHeaderInfo::Multi {
            recipients: vec![
                RecipientInfo { kem_variant: 768 },
                RecipientInfo {
                    kem_variant: 0x0302,
                },
            ],
            nonce: [0; NONCE_LEN],
            original_size: 7,
        };
        let f = describe(&info);
        assert_eq!(field(&f, "header_authenticated").value, "unknown");
        assert_eq!(field(&f, "version").value, "0x04");
        let f = describe_with_raw_version(&info, VERSION_V4 | VERSION_AUTH_BIT);
        assert_eq!(field(&f, "header_authenticated").value, "yes");
        assert_eq!(field(&f, "version").value, "0x84");
        assert_eq!(field(&f, "recipient_count").value, "2");
        let anon = field(&f, "recipient_anonymity");
        assert_eq!(anon.severity, FieldSeverity::Warning);
        let slots: Vec<_> = f.iter().filter(|x| x.key == "recipient").collect();
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[1].label, "Slot 1 KEM");
        assert_eq!(slots[1].value, "X-Wing (ML-KEM-768 + X25519)");
    }

    #[test]
    fn anon_v8_and_v9() {
        let mk = |version| PqfHeaderInfo::AnonMultiV8 {
            version,
            slot_count: 4,
            nonce: [0; NONCE_LEN],
            original_size: 0,
        };
        let f = describe(&mk(VERSION_V9));
        assert_eq!(
            field(&f, "format").value,
            "v9 (padded anonymous multi-recipient)"
        );
        assert_eq!(field(&f, "slot_count").value, "4");
        assert_eq!(
            field(&f, "recipient_anonymity").value,
            "full (variant-blind + count-padded)"
        );
        let f = describe(&mk(VERSION_V8 | VERSION_AUTH_BIT));
        assert_eq!(field(&f, "format").value, "v8 (anonymous multi-recipient)");
        assert_eq!(field(&f, "header_authenticated").value, "yes");
    }

    fn passphrase(m_kib: u32, t_cost: u32, p_cost: u32, flags: u8) -> Vec<HeaderField> {
        describe(&PqfHeaderInfo::Passphrase {
            version: VERSION_V10 | VERSION_AUTH_BIT,
            m_kib,
            t_cost,
            p_cost,
            flags,
            nonce: [0; NONCE_LEN],
            original_size: 1,
        })
    }

    #[test]
    fn passphrase_second_factor_and_kdf_ceiling() {
        let f = passphrase(65536, 3, 4, 0);
        assert_eq!(field(&f, "kdf").value, "m=65536 KiB, t=3, p=4");
        assert_eq!(field(&f, "second_factor").value, "none");
        assert!(f.iter().all(|x| x.key != "kdf_limit"));
        assert_eq!(
            field(&passphrase(65536, 3, 4, 1), "second_factor").value,
            "keyfile"
        );
        assert_eq!(
            field(&passphrase(65536, 3, 4, 2), "second_factor").value,
            "FIDO2 token"
        );
        assert_eq!(
            field(&passphrase(65536, 3, 4, 4), "second_factor").value,
            "WebAuthn PRF"
        );
        assert_eq!(
            field(&passphrase(65536, 3, 4, 3), "second_factor").value,
            "keyfile + FIDO2 token"
        );

        let f = passphrase(131072, 3, 4, 0);
        let lim = field(&f, "kdf_limit");
        assert_eq!(lim.severity, FieldSeverity::Warning);
        assert!(lim
            .note
            .as_deref()
            .unwrap()
            .contains("--max-kdf-mem 131072"));
        let f = passphrase(65536, 3, 8, 0);
        assert!(field(&f, "kdf_limit").value.contains("p=8"));
    }

    #[test]
    fn describe_real_file_matches_inspect() {
        let (pk, _) = crate::keygen::keygen_bytes(512, None).unwrap();
        let mut ct = Vec::new();
        crate::encrypt::encrypt_stream(&pk, 3, 4096, &mut &b"abc"[..], &mut ct).unwrap();
        let info = inspect_stream(&mut ct.as_slice()).unwrap();
        let f = describe_with_raw_version(&info, ct[4]);
        assert_eq!(field(&f, "format").value, "v5 (configurable chunk)");
        assert_eq!(field(&f, "kem_variant_name").value, "ML-KEM-512");
        assert_eq!(field(&f, "chunk_size").value, "4096 bytes");
        assert_eq!(field(&f, "original_size").value, "3 bytes");
        assert_eq!(field(&f, "version").value, format!("{:#04x}", ct[4]));
    }
}
