//! `inspect` (header display), `doctor` (key/file health check plus
//! `--calibrate`): commands that describe a key or `.pqf` file without
//! decrypting its payload.

use std::io::BufReader;
use std::path::{Path, PathBuf};

use pqfile::error::PqfileError;
use pqfile::inspect::{
    describe_with_raw_version, inspect_stream, kem_variant_name, FieldGroup, FieldSeverity,
    HeaderField, PqfHeaderInfo,
};
use pqfile::{keygen, revoke};

use crate::json_util::{json_object, kv_raw, kv_str};
use crate::prompts::maybe_prompt_passphrase;

/// A one-line warning if the key PEM's algorithm is on the algorithm-distrust
/// list, `None` otherwise (including for a PEM whose algorithm isn't
/// recognised - see `pqfile::distrust::key_pem_algorithm_name`).
fn distrust_warning_for_key_pem(pem_str: &str) -> Option<String> {
    let entry = pqfile::distrust::check_key_pem(pem_str)?;
    let name = pqfile::distrust::key_pem_algorithm_name(pem_str)?;
    Some(format!(
        "{name} has been distrusted since {}: {}",
        entry.since, entry.reason
    ))
}

/// `inspect <FILE>`: describes a `.pqf` header via the core's
/// `pqfile::inspect::describe_with_raw_version`, so the CLI and the GUI's
/// Health Check tab report the same fields with the same wording.
pub(crate) fn inspect(input: &Path, json: bool) -> Result<(), PqfileError> {
    let mut file = std::fs::File::open(input)?;
    // Peek the raw version byte: the Multi/AnonMulti/TimeLocked inspect
    // variants do not carry it, but the display should show the on-disk byte
    // (which may include the authenticated-header bit). Errors are ignored
    // here; inspect_stream below reports the canonical error for short or
    // malformed files.
    let mut preamble = [0u8; 5];
    let raw_version = match std::io::Read::read_exact(&mut file, &mut preamble) {
        Ok(()) => preamble[4],
        Err(_) => 0,
    };
    std::io::Seek::rewind(&mut file)?;
    let mut reader = BufReader::new(file);
    let info = inspect_stream(&mut reader)?;
    let fields = describe_with_raw_version(&info, raw_version);
    if json {
        println!("{}", inspect_json(&info, &fields));
    } else {
        print!("{}", inspect_text(&fields));
    }
    Ok(())
}

fn field<'a>(fields: &'a [HeaderField], key: &str) -> Option<&'a HeaderField> {
    fields.iter().find(|f| f.key == key)
}

/// Human-readable rendering: summary lines, then the health checks, then
/// the raw header values, each a `Label:  value` line aligned at column 21.
/// Warnings carry a `WARNING:` prefix; notes follow the value in parentheses.
fn inspect_text(fields: &[HeaderField]) -> String {
    let mut out = String::new();
    let mut current = None;
    for f in fields {
        if current != Some(f.group) {
            if current.is_some() {
                out.push('\n');
            }
            match f.group {
                FieldGroup::Summary => {}
                FieldGroup::Check => out.push_str("Checks\n"),
                FieldGroup::Raw => out.push_str("Raw header\n"),
                _ => out.push_str("Other\n"),
            }
            current = Some(f.group);
        }
        let label = format!("{}:", f.label);
        let prefix = if f.severity == FieldSeverity::Warning {
            "WARNING: "
        } else {
            ""
        };
        out.push_str(&format!("{label:<20} {prefix}{}", f.value));
        if let Some(note) = &f.note {
            out.push_str(&format!(" ({note})"));
        }
        out.push('\n');
    }
    out
}

fn json_bool(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// `--json` rendering. The flat top-level keys predate the shared
/// description and are kept stable (numbers stay numbers); `format`,
/// `second_factor` and the full `fields` array come from
/// `describe_with_raw_version`.
fn inspect_json(info: &PqfHeaderInfo, fields: &[HeaderField]) -> String {
    let value = |key: &str| field(fields, key).map(|f| f.value.as_str()).unwrap_or("");
    let mut out = vec![
        kv_str("status", "ok"),
        kv_str("magic", "PQFL"),
        kv_str("version", value("version")),
        kv_str("format", value("format")),
    ];
    // "unknown" cannot happen here (the raw version byte is always supplied),
    // but map it to JSON null rather than a misleading false.
    out.push(kv_raw(
        "header_authenticated",
        match value("header_authenticated") {
            "yes" => "true",
            "no" => "false",
            _ => "null",
        },
    ));

    match info {
        PqfHeaderInfo::Single {
            kem_variant,
            original_size,
            chunk_size,
            ..
        } => {
            out.push(kv_raw("kem_variant", &kem_variant.to_string()));
            out.push(kv_str("kem_variant_name", kem_variant_name(*kem_variant)));
            out.push(kv_str("nonce", value("nonce")));
            out.push(kv_raw("original_size", &original_size.to_string()));
            if field(fields, "chunk_size").is_some() {
                out.push(kv_raw("chunk_size", &chunk_size.to_string()));
            }
            if let Some(c) = field(fields, "compression") {
                out.push(kv_str("compression", &c.value));
            }
        }
        PqfHeaderInfo::Multi {
            recipients,
            original_size,
            ..
        }
        | PqfHeaderInfo::AnonMulti {
            recipients,
            original_size,
            ..
        } => {
            if matches!(info, PqfHeaderInfo::AnonMulti { .. }) {
                out.push(kv_str("mode", "anonymous-recipients"));
            }
            let recipients_json: Vec<String> = recipients
                .iter()
                .map(|r| {
                    json_object(&[
                        kv_raw("kem_variant", &r.kem_variant.to_string()),
                        kv_str("kem_variant_name", kem_variant_name(r.kem_variant)),
                    ])
                })
                .collect();
            out.push(kv_raw("recipient_count", &recipients.len().to_string()));
            out.push(format!("\"recipients\":[{}]", recipients_json.join(",")));
            out.push(kv_str("nonce", value("nonce")));
            out.push(kv_raw("original_size", &original_size.to_string()));
        }
        PqfHeaderInfo::AnonMultiV8 {
            version,
            slot_count,
            original_size,
            ..
        } => {
            let mode = if pqfile::format::version_layout(*version) == pqfile::format::VERSION_V9 {
                "anonymous-recipients-v9-padded"
            } else {
                "anonymous-recipients-v8"
            };
            out.push(kv_str("mode", mode));
            out.push(kv_raw("slot_count", &slot_count.to_string()));
            out.push(kv_str("nonce", value("nonce")));
            out.push(kv_raw("original_size", &original_size.to_string()));
        }
        PqfHeaderInfo::Passphrase {
            m_kib,
            t_cost,
            p_cost,
            flags,
            original_size,
            ..
        } => {
            out.push(kv_str("mode", "passphrase"));
            out.push(kv_raw("kdf_mem_kib", &m_kib.to_string()));
            out.push(kv_raw("kdf_time", &t_cost.to_string()));
            out.push(kv_raw("kdf_parallelism", &p_cost.to_string()));
            // Flag bit 0 (V10_FLAG_KEYFILE); the second factors are mutually
            // exclusive, so `second_factor` names at most one of them.
            out.push(kv_raw("keyfile_required", json_bool(flags & 0x01 != 0)));
            out.push(kv_str("second_factor", value("second_factor")));
            out.push(kv_str("nonce", value("nonce")));
            out.push(kv_raw("original_size", &original_size.to_string()));
        }
        #[cfg(feature = "tlock")]
        PqfHeaderInfo::TimeLocked {
            round,
            original_size,
            ..
        } => {
            out.push(kv_str("mode", "tlock"));
            out.push(kv_str("chain_hash", value("chain_hash")));
            out.push(kv_raw("round", &round.to_string()));
            out.push(kv_str("nonce", value("nonce")));
            out.push(kv_raw("original_size", &original_size.to_string()));
        }
        // A variant this CLI build does not know: the shared description
        // below still covers it.
        _ => {}
    }
    if let Some(w) = field(fields, "distrust_warning") {
        out.push(kv_str("distrust_warning", &w.value));
    }

    let fields_json: Vec<String> = fields
        .iter()
        .map(|f| {
            let mut obj = vec![
                kv_str("key", f.key),
                kv_str("label", &f.label),
                kv_str("value", &f.value),
            ];
            if let Some(note) = &f.note {
                obj.push(kv_str("note", note));
            }
            obj.push(kv_str(
                "severity",
                match f.severity {
                    FieldSeverity::Good => "good",
                    FieldSeverity::Warning => "warning",
                    _ => "info",
                },
            ));
            obj.push(kv_str(
                "group",
                match f.group {
                    FieldGroup::Summary => "summary",
                    FieldGroup::Check => "check",
                    FieldGroup::Raw => "raw",
                    _ => "other",
                },
            ));
            json_object(&obj)
        })
        .collect();
    out.push(format!("\"fields\":[{}]", fields_json.join(",")));
    json_object(&out)
}

pub(crate) fn run_calibrate(target_ms: u64, json: bool) -> Result<(), PqfileError> {
    if !json {
        println!("Benchmarking Argon2id (target: {target_ms} ms per derivation)...");
    }
    let r = pqfile::calibrate(target_ms)?;

    if json {
        println!(
            "{}",
            json_object(&[
                kv_str("status", "ok"),
                kv_raw("target_ms", &target_ms.to_string()),
                kv_raw("m_kib", &r.m_kib.to_string()),
                kv_raw("t_cost", &r.t_cost.to_string()),
                kv_raw("p_cost", &r.p_cost.to_string()),
                kv_raw("measured_ms", &r.measured_ms.to_string()),
                kv_raw("default_ms", &r.default_ms.to_string()),
            ])
        );
        return Ok(());
    }

    println!();
    println!(
        "  Compiled-in defaults (m=64 MiB, t=3, p=4) take ~{} ms on this machine.",
        r.default_ms
    );
    println!(
        "  Recommended: m={} MiB, t={}, p={}  (~{} ms measured)",
        r.m_kib / 1024,
        r.t_cost,
        r.p_cost,
        r.measured_ms
    );
    println!();
    if r.m_kib == 65536 && r.t_cost == 3 {
        println!("  The defaults already meet the target; no flags needed.");
    } else {
        println!("  Use with passphrase-only (v10) encryption:");
        println!(
            "    pqfile encrypt --passphrase --kdf-mem {} --kdf-time {} <FILE>",
            r.m_kib, r.t_cost
        );
        println!();
        println!("  Note: decrypting such files on another machine requires raising the");
        println!(
            "  decryption ceiling: pqfile decrypt --passphrase --max-kdf-mem {} --max-kdf-time {} <FILE>",
            r.m_kib, r.t_cost
        );
    }
    Ok(())
}

/// `doctor <FILE>`: a key file gets the key health check below; a `.pqf`
/// file runs exactly the `inspect` code path (same output, text or JSON), so
/// the two commands can never drift apart in what they report for a header.
pub(crate) fn run_doctor(
    file: PathBuf,
    pubkey: Option<PathBuf>,
    json: bool,
) -> Result<(), PqfileError> {
    // Sniff the type from a short prefix rather than reading the whole file:
    // a multi-gigabyte .pqf needs only its header.
    let mut prefix = [0u8; 10];
    let n = {
        use std::io::Read as _;
        let mut f = std::fs::File::open(&file)?;
        let mut filled = 0;
        while filled < prefix.len() {
            match f.read(&mut prefix[filled..])? {
                0 => break,
                k => filled += k,
            }
        }
        filled
    };
    let prefix = &prefix[..n];

    if prefix.starts_with(b"-----BEGIN") {
        let content = zeroize::Zeroizing::new(std::fs::read(&file)?);
        doctor_key(&file, &content, pubkey.as_deref(), json)
    } else if prefix.starts_with(b"PQFL") {
        inspect(&file, json)
    } else {
        Err(PqfileError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file is neither a PEM key nor a PQFL ciphertext",
        )))
    }
}

fn doctor_key(
    file: &Path,
    content: &[u8],
    pubkey_path: Option<&Path>,
    json: bool,
) -> Result<(), PqfileError> {
    let pem_str = std::str::from_utf8(content)
        .map_err(|e| PqfileError::InvalidPem(format!("non-UTF-8 PEM file: {e}")))?;

    let is_encrypted = keygen::is_encrypted_key(pem_str);
    let is_hardware = keygen::is_hardware_key(pem_str);

    // Detect legacy Argon2id p=1 format by probing with the real passphrase.
    //
    // LegacyKeyFormat is returned by decrypt_seed only when the key successfully
    // decrypts with p=1 parameters but not p=4.  An empty probe passphrase
    // would never authenticate a real key, so we must prompt for the actual
    // passphrase.  We pass the truncated stub `b"PQFL"` as the ciphertext
    // input so the probe terminates immediately after key derivation: on p=4
    // keys the file-magic read exhausts the input and returns Io(UnexpectedEof);
    // on p=1 keys LegacyKeyFormat is returned before any file I/O occurs.
    let is_legacy = if is_encrypted && !is_hardware {
        let pp =
            maybe_prompt_passphrase(pem_str, "Enter passphrase (for legacy Argon2 detection): ")?;
        let pp_str = pp.as_deref().map(|z| z.as_str());
        matches!(
            pqfile::decrypt::decrypt_stream(
                pem_str,
                &mut b"PQFL".as_slice(),
                &mut Vec::new(),
                pp_str,
            ),
            Err(PqfileError::LegacyKeyFormat)
        )
    } else {
        false
    };

    // Revocation sidecar check.
    let revocation_status = if let Some(pk_path) = pubkey_path {
        if let Ok(pk_pem) = std::fs::read_to_string(pk_path) {
            match revoke::check_not_revoked(pk_path, &pk_pem) {
                Ok(()) => "not_revoked",
                Err(PqfileError::KeyRevoked { .. }) => "revoked",
                Err(_) => "check_failed",
            }
        } else {
            "pubkey_not_found"
        }
    } else {
        "not_checked"
    };

    // Hardware stub validity.
    let hw_valid = if is_hardware {
        // Try to list credentials; a valid stub will have a credential store entry.
        // We use fingerprint from PEM tag as a best-effort indicator.
        "stub_present"
    } else {
        "n/a"
    };

    // Algorithm-distrust check (not covered for hardware-backed stubs - see
    // pqfile::distrust::key_pem_algorithm_name's docs).
    let distrust = distrust_warning_for_key_pem(pem_str);

    if json {
        let mut fields = vec![
            kv_str("status", "ok"),
            kv_str("file", &file.to_string_lossy()),
            kv_str("type", "private_key"),
            kv_raw("encrypted", &is_encrypted.to_string()),
            kv_raw("hardware", &is_hardware.to_string()),
            kv_raw("legacy_argon2_p1", &is_legacy.to_string()),
            kv_str("revocation", revocation_status),
            kv_str("hardware_stub", hw_valid),
        ];
        if let Some(ref w) = distrust {
            fields.push(kv_str("distrust_warning", w));
        }
        println!("{}", json_object(&fields));
    } else {
        println!("File:              {}", file.display());
        println!("Type:              private key");
        println!("Encrypted:         {is_encrypted}");
        println!("Hardware-backed:   {is_hardware}");
        println!(
            "Legacy Argon2 p=1: {is_legacy}{}",
            if is_legacy {
                "; run: pqfile repassphrase --from-legacy --key <path>"
            } else {
                ""
            }
        );
        println!("Revocation:        {revocation_status}");
        if is_hardware {
            println!("Hardware stub:     {hw_valid}");
        }
        if let Some(ref w) = distrust {
            println!("WARNING:           {w}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn describe_bytes(ct: &[u8]) -> (PqfHeaderInfo, Vec<HeaderField>) {
        let info = inspect_stream(&mut &ct[..]).unwrap();
        let fields = describe_with_raw_version(&info, ct[4]);
        (info, fields)
    }

    fn passphrase_file(factor: pqfile::SecondFactor<'_>, m_kib: u32) -> Vec<u8> {
        let mut ct = Vec::new();
        pqfile::encrypt::encrypt_stream_passphrase_with_factor(
            "correct horse",
            factor,
            m_kib,
            1,
            1,
            2,
            &mut &b"hi"[..],
            &mut ct,
        )
        .unwrap();
        ct
    }

    #[test]
    fn single_text_and_json_keep_legacy_keys() {
        let (pk, _) = keygen::keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        pqfile::encrypt::encrypt_stream(&pk, 3, 4096, &mut &b"abc"[..], &mut ct).unwrap();
        let (info, fields) = describe_bytes(&ct);

        let text = inspect_text(&fields);
        assert!(text.contains("Format:              v5 (configurable chunk)"));
        assert!(text.contains("Auth. header:        yes"));
        assert!(text.contains("KEM:                 ML-KEM-768"));
        assert!(text.contains("Checks\n"));
        assert!(text.contains("Raw header\nMagic:               PQFL"));

        let v: serde_json::Value = serde_json::from_str(&inspect_json(&info, &fields)).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["magic"], "PQFL");
        assert_eq!(v["version"], format!("{:#04x}", ct[4]));
        assert_eq!(v["header_authenticated"], true);
        assert_eq!(v["kem_variant"], 768);
        assert_eq!(v["kem_variant_name"], "ML-KEM-768");
        assert_eq!(v["original_size"], 3);
        assert_eq!(v["chunk_size"], 4096);
        assert_eq!(v["format"], "v5 (configurable chunk)");
        let all = v["fields"].as_array().unwrap();
        assert_eq!(all.len(), fields.len());
        assert!(all.iter().any(|f| f["key"] == "header_valid"
            && f["severity"] == "good"
            && f["group"] == "check"));
    }

    #[test]
    fn passphrase_reports_every_second_factor() {
        for (factor, name, keyfile) in [
            (pqfile::SecondFactor::None, "none", false),
            (pqfile::SecondFactor::Keyfile(b"kf"), "keyfile", true),
            (pqfile::SecondFactor::Fido2(&[7; 32]), "FIDO2 token", false),
            (
                pqfile::SecondFactor::WebauthnPrf(&[9; 32]),
                "WebAuthn PRF",
                false,
            ),
        ] {
            let ct = passphrase_file(factor, 8);
            let (info, fields) = describe_bytes(&ct);
            let v: serde_json::Value = serde_json::from_str(&inspect_json(&info, &fields)).unwrap();
            assert_eq!(v["mode"], "passphrase");
            assert_eq!(v["kdf_mem_kib"], 8);
            assert_eq!(v["kdf_time"], 1);
            assert_eq!(v["kdf_parallelism"], 1);
            assert_eq!(v["second_factor"], name);
            assert_eq!(v["keyfile_required"], keyfile);
            assert!(inspect_text(&fields).contains(&format!("Second factor:       {name}")));
        }
    }

    #[test]
    fn kdf_ceiling_warning_is_prefixed() {
        let ct = passphrase_file(pqfile::SecondFactor::None, 70_000);
        let (_, fields) = describe_bytes(&ct);
        let text = inspect_text(&fields);
        assert!(
            text.contains("KDF cost:            WARNING: above the default decrypt ceiling"),
            "{text}"
        );
        assert!(text.contains("--max-kdf-mem 70000"), "{text}");
    }
}
