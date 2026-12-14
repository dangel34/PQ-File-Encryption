//! `decrypt` and `check`: recipient-key, passphrase (v10), stealth, and
//! time-locked (v11) decryption, plus `tlock round` (round-number lookup).

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use pqfile::decrypt;
use pqfile::error::PqfileError;
use pqfile::seek_decrypt::SeekableDecryptor;

use crate::config::load_config;
use crate::io_util::{
    derive_fido2_secret, emit_json_ok, open_reader, peek_original_size, read_keyfile,
    resolve_decrypt_out_path, CliOutput, PARALLEL_BATCH_SIZE,
};
use crate::json_util::{json_object, kv_raw, kv_str};
use crate::prompts::{maybe_prompt_passphrase, prompt_passphrase};

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_decrypt(
    key: Option<PathBuf>,
    passphrase_v10: bool,
    keyfile: Option<PathBuf>,
    fido2: Option<PathBuf>,
    no_config: bool,
    max_kdf_mem: u32,
    max_kdf_time: u32,
    input: String,
    output: Option<String>,
    parallel: bool,
    force: bool,
    stealth: bool,
    tlock: bool,
    tlock_url: Option<String>,
    resume: bool,
    fec: bool,
    #[cfg(feature = "audit")] audit_log: Option<PathBuf>,
    #[cfg(feature = "audit")] audit_key: Option<PathBuf>,
    #[cfg(feature = "audit")] audit_recipient: Option<String>,
    json: bool,
) -> Result<(), PqfileError> {
    // Merge config-file defaults for --audit-log/--audit-key/--audit-recipient
    // once, here, before any of the branches below - each of resume/tlock/
    // stealth/passphrase/key-based only ever executes one path per invocation
    // (mutually exclusive, unlike encrypt's --recursive), so there is no
    // repeated-passphrase-prompt concern that would need special-casing.
    #[cfg(feature = "audit")]
    let (audit_log, audit_key, audit_recipient) = {
        let cfg = load_config(no_config)?;
        (
            audit_log.or(cfg.audit_log),
            audit_key.or(cfg.audit_key),
            audit_recipient.or(cfg.audit_recipient),
        )
    };
    if resume {
        if tlock {
            return Err(PqfileError::Io(io::Error::other(
                "--resume is not supported with --tlock",
            )));
        }
        let fingerprint =
            run_decrypt_resumable(key, no_config, &input, output.as_deref(), force, json)?;
        // A resumed decrypt is still a decrypt: log it like every other path.
        #[cfg(feature = "audit")]
        log_decrypt_event(
            &audit_log,
            &audit_key,
            &audit_recipient,
            &input,
            &fingerprint,
        )?;
        #[cfg(not(feature = "audit"))]
        let _ = fingerprint;
        return Ok(());
    }
    let (to_stdout, out_path) = resolve_decrypt_out_path(&input, output.as_deref(), force)?;
    let reader = open_reader(&input)?;
    let mut reader = maybe_wrap_fec(reader, fec, &input)?;

    if tlock {
        let result = run_decrypt_tlock(
            tlock_url.as_deref(),
            &mut *reader,
            &input,
            to_stdout,
            &out_path,
            json,
        );
        #[cfg(feature = "audit")]
        if result.is_ok() {
            log_decrypt_event(&audit_log, &audit_key, &audit_recipient, &input, "tlock")?;
        }
        return result;
    }

    if stealth {
        let key_path = resolve_key_path(key, no_config)?;
        let privkey_pem = crate::io_util::read_secret_pem(&key_path)?;
        let pp = maybe_prompt_passphrase(&privkey_pem, "Enter passphrase for private key: ")?;
        let pp_str = pp.as_deref().map(|z| z.as_str());
        let mut writer = CliOutput::new(to_stdout, &out_path)?;
        // decrypt_stream_stealth truncates any Padmé padding tail internally,
        // so no TruncatingWriter wrapping is needed here (unlike the normal
        // path below, there is no header to peek anyway).
        decrypt::decrypt_stream_stealth(&privkey_pem, &mut *reader, &mut writer, pp_str)?;
        writer.commit()?;
        #[cfg(feature = "audit")]
        log_decrypt_event(
            &audit_log,
            &audit_key,
            &audit_recipient,
            &input,
            &pqfile::keygen::fingerprint_pem(&privkey_pem),
        )?;
        emit_json_ok(json, to_stdout, &out_path)?;
        return Ok(());
    }

    // Cap decrypted output at the header's declared original_size, silently
    // dropping any Padmé padding tail. A no-op for every file that wasn't
    // padded (they already decrypt to exactly original_size bytes) or whose
    // size couldn't be peeked (0 disables truncation) - no --pad flag needed
    // at decrypt time.
    let mut writer = pqfile::padding::TruncatingWriter::new(
        CliOutput::new(to_stdout, &out_path)?,
        peek_original_size(&input),
    );

    #[cfg(feature = "audit")]
    #[allow(unused_assignments)]
    let mut key_fingerprint = String::from("passphrase");
    if passphrase_v10 {
        let pp = prompt_passphrase("Enter passphrase: ")?;
        if let Some(ref kf_path) = keyfile {
            let kf = read_keyfile(kf_path)?;
            decrypt::decrypt_stream_passphrase_keyfile_with_limits(
                pp.as_str(),
                &kf,
                max_kdf_mem,
                max_kdf_time,
                &mut *reader,
                &mut writer,
            )?;
        } else if let Some(ref fido2_path) = fido2 {
            let hmac_secret = derive_fido2_secret(fido2_path)?;
            decrypt::decrypt_stream_passphrase_fido2_with_limits(
                pp.as_str(),
                &hmac_secret,
                max_kdf_mem,
                max_kdf_time,
                &mut *reader,
                &mut writer,
            )?;
        } else {
            decrypt::decrypt_stream_passphrase_with_limits(
                pp.as_str(),
                max_kdf_mem,
                max_kdf_time,
                &mut *reader,
                &mut writer,
            )?;
        }
    } else {
        let key_path = resolve_key_path(key, no_config)?;
        let privkey_pem = crate::io_util::read_secret_pem(&key_path)?;
        let pp = maybe_prompt_passphrase(&privkey_pem, "Enter passphrase for private key: ")?;
        let pp_str = pp.as_deref().map(|z| z.as_str());
        if parallel {
            decrypt::decrypt_stream_parallel(
                &privkey_pem,
                &mut *reader,
                &mut writer,
                pp_str,
                PARALLEL_BATCH_SIZE,
            )?;
        } else {
            decrypt::decrypt_stream(&privkey_pem, &mut *reader, &mut writer, pp_str)?;
        }
        #[cfg(feature = "audit")]
        {
            key_fingerprint = pqfile::keygen::fingerprint_pem(&privkey_pem);
        }
    }
    let mut writer = writer.into_inner();
    writer.commit()?;
    #[cfg(feature = "audit")]
    log_decrypt_event(
        &audit_log,
        &audit_key,
        &audit_recipient,
        &input,
        &key_fingerprint,
    )?;

    emit_json_ok(json, to_stdout, &out_path)?;
    Ok(())
}

/// `decrypt --resume`: v3/v5 (single-recipient, chunked) files only. Unlike
/// `encrypt --resume`, no checkpoint sidecar is needed - the ciphertext
/// doesn't change between attempts and `-k` supplies the private key every
/// time, so an existing partial output's own length is enough to know how
/// far decryption already got. The last whole chunk apparently present is
/// always redone rather than trusted (harmless and idempotent), since a
/// plain byte-length check can't distinguish "this chunk finished writing"
/// from "the file happens to be a multiple of chunk_size for some other
/// reason" the way `encrypt --resume`'s explicit tag-verification step can.
///
/// The existing prefix is never trusted on length alone: every chunk it
/// claims to contain is re-decrypted and compared against the bytes on disk,
/// and decryption resumes from the first chunk that does not match. If the
/// output exists but not even its first chunk matches, it is an unrelated
/// file, so it is only overwritten with `--force`.
fn run_decrypt_resumable(
    key: Option<PathBuf>,
    no_config: bool,
    input: &str,
    output: Option<&str>,
    force: bool,
    json: bool,
) -> Result<String, PqfileError> {
    if input == "-" {
        return Err(PqfileError::Io(io::Error::other(
            "--resume requires a real input file, not stdin",
        )));
    }
    let out = output.unwrap_or("");
    if out == "-" {
        return Err(PqfileError::Io(io::Error::other(
            "--resume requires a real output file, not stdout",
        )));
    }
    let out_path: PathBuf = if out.is_empty() {
        PathBuf::from(input).with_extension("")
    } else {
        PathBuf::from(out)
    };

    let key_path = resolve_key_path(key, no_config)?;
    let privkey_pem = crate::io_util::read_secret_pem(&key_path)?;
    let pp = maybe_prompt_passphrase(&privkey_pem, "Enter passphrase for private key: ")?;
    let pp_str = pp.as_deref().map(|z| z.as_str());

    let ct_file = std::fs::File::open(input)?;
    let mut sd = SeekableDecryptor::open(ct_file, &privkey_pem, pp_str)?;
    let chunk_size = sd.chunk_size() as u64;
    let num_chunks = sd.num_chunks();

    let already_bytes = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
    let safe_chunks =
        (already_bytes / chunk_size).min(u64::from(num_chunks.saturating_sub(1))) as u32;

    let mut out_file = open_resume_output(&out_path)?;

    // Verify the prefix chunk by chunk instead of trusting its length.
    let mut verified_chunks: u32 = 0;
    if safe_chunks > 0 {
        let mut existing = zeroize::Zeroizing::new(vec![0u8; chunk_size as usize]);
        out_file.seek(SeekFrom::Start(0)).map_err(PqfileError::Io)?;
        for idx in 0..safe_chunks {
            let pt = sd.read_chunk(idx)?;
            let buf = &mut existing[..pt.len()];
            out_file.read_exact(buf).map_err(PqfileError::Io)?;
            if buf[..] != pt[..] {
                break;
            }
            verified_chunks += 1;
        }
    }
    if verified_chunks == 0 && already_bytes > 0 && !force {
        return Err(PqfileError::OutputExists(out_path));
    }
    if verified_chunks < safe_chunks && !json {
        eprintln!(
            "  note: existing output matched only {verified_chunks} of {safe_chunks} chunks; rewriting from there"
        );
    }
    let keep_bytes = u64::from(verified_chunks) * chunk_size;
    out_file.set_len(keep_bytes).map_err(PqfileError::Io)?;
    out_file
        .seek(SeekFrom::Start(keep_bytes))
        .map_err(PqfileError::Io)?;

    for idx in verified_chunks..num_chunks {
        let pt = sd.read_chunk(idx)?;
        out_file.write_all(&pt).map_err(PqfileError::Io)?;
    }
    out_file.flush().map_err(PqfileError::Io)?;

    emit_json_ok(json, false, &out_path)?;
    Ok(pqfile::keygen::fingerprint_pem(&privkey_pem))
}

/// Opens the `--resume` output for reading and writing in place, refusing to
/// go through a symlink (or any non-regular file).
///
/// `--resume` can't use the atomic temp-file-and-rename every other output
/// path uses, since the point is to keep the bytes already written. Opening
/// the path plainly would follow a symlink planted there and truncate and
/// overwrite whatever it points at. Instead:
/// - a new output is created with `create_new`, which fails on any existing
///   entry, a dangling symlink included, rather than following it;
/// - an existing one must be a regular file. On Windows the open itself
///   doesn't follow reparse points. On Unix the opened file's device and inode
///   must match a fresh `lstat` of the path, so a swap between the check and
///   the open is caught before any byte is written.
fn open_resume_output(path: &Path) -> Result<std::fs::File, PqfileError> {
    let refuse = || {
        PqfileError::Io(io::Error::other(format!(
            "--resume refuses to write through a symlink or non-regular file: {}",
            path.display()
        )))
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(refuse()),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            opts.create_new(true);
        }
        Err(e) => return Err(PqfileError::Io(e)),
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(refuse());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let now = std::fs::symlink_metadata(path)?;
        if !now.file_type().is_file() || now.dev() != opened.dev() || now.ino() != opened.ino() {
            return Err(refuse());
        }
    }
    Ok(file)
}

/// Wraps `reader` in a [`pqfile::fec::FecRepairReader`] when `--fec` was
/// passed, transparently repairing bit rot using the `<input>.fec` sidecar
/// before any decrypt/check path sees the bytes. Requires a real input file
/// (not stdin) and the sidecar to actually exist.
#[cfg(feature = "fec")]
fn maybe_wrap_fec(
    reader: Box<dyn io::Read>,
    fec: bool,
    input: &str,
) -> Result<Box<dyn io::Read>, PqfileError> {
    if !fec {
        return Ok(reader);
    }
    if input == "-" {
        return Err(PqfileError::Io(io::Error::other(
            "--fec is not supported with stdin input",
        )));
    }
    let mut fec_path = std::ffi::OsString::from(input);
    fec_path.push(".fec");
    let parity = std::fs::File::open(&fec_path).map_err(|e| {
        PqfileError::Io(io::Error::other(format!(
            "--fec sidecar not found or unreadable ({}): {e}",
            Path::new(&fec_path).display()
        )))
    })?;
    Ok(Box::new(pqfile::fec::FecRepairReader::new(reader, parity)?))
}

#[cfg(not(feature = "fec"))]
fn maybe_wrap_fec(
    reader: Box<dyn io::Read>,
    _fec: bool,
    _input: &str,
) -> Result<Box<dyn io::Read>, PqfileError> {
    Ok(reader)
}

/// After a successful decrypt, if `--audit-log` (or its config-file
/// default) is set, appends a signed+encrypted audit record for this event.
/// The fingerprinted file is the *ciphertext* input, not the recovered
/// plaintext - the artifact of record for a decrypt event is which
/// encrypted file was opened, mirroring what `encrypt` logs (the produced
/// ciphertext, never the plaintext) so nothing plaintext-derived ever
/// enters the log. Not supported with stdin input, since there is no file
/// to fingerprint.
#[cfg(feature = "audit")]
fn log_decrypt_event(
    audit_log: &Option<PathBuf>,
    audit_key: &Option<PathBuf>,
    audit_recipient: &Option<String>,
    input: &str,
    key_fingerprint: &str,
) -> Result<(), PqfileError> {
    let Some(target) = crate::commands::audit::AuditTarget::resolve(
        audit_log.clone(),
        audit_key.clone(),
        audit_recipient.clone(),
        &crate::config::CliConfig::default(),
    )?
    else {
        return Ok(());
    };
    if input == "-" {
        return Err(PqfileError::Io(io::Error::other(
            "--audit-log is not supported with stdin input",
        )));
    }
    let fingerprint = crate::commands::audit::fingerprint_file(Path::new(input))?;
    target.append("decrypt", fingerprint, key_fingerprint)
}

/// Always present regardless of the `tlock` feature so `run_decrypt`/`run_check`
/// don't need their own `#[cfg]` branch: without the feature, `tlock` is
/// always `false` (the CLI flag doesn't exist to set it), so this is provably
/// unreachable in that build, but still has to type-check. Mirrors
/// `derive_fido2_secret`'s pattern.
#[allow(clippy::too_many_arguments)]
fn run_decrypt_tlock(
    #[cfg_attr(not(feature = "tlock"), allow(unused_variables))] relay_url: Option<&str>,
    #[cfg_attr(not(feature = "tlock"), allow(unused_variables))] reader: &mut dyn io::Read,
    input: &str,
    to_stdout: bool,
    out_path: &Path,
    json: bool,
) -> Result<(), PqfileError> {
    #[cfg(feature = "tlock")]
    {
        if !json {
            eprintln!(
                "Fetching drand beacon signature{}...",
                relay_url.map(|u| format!(" from {u}")).unwrap_or_default()
            );
        }
        let mut writer = pqfile::padding::TruncatingWriter::new(
            CliOutput::new(to_stdout, out_path)?,
            peek_original_size(input),
        );
        pqfile::tlock::decrypt_stream_tlock(relay_url, reader, &mut writer)?;
        let mut writer = writer.into_inner();
        writer.commit()?;
        emit_json_ok(json, to_stdout, out_path)?;
        Ok(())
    }
    #[cfg(not(feature = "tlock"))]
    {
        let _ = (input, to_stdout, out_path, json);
        unreachable!("tlock feature disabled; --tlock CLI flag does not exist without it")
    }
}

/// `Write` sink that discards everything but remembers how many bytes passed through.
struct CountingSink(u64);

impl io::Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Resolves the private key path for decrypt/check: the explicit `-k` flag
/// wins, then the config file's `key` entry.
fn resolve_key_path(key: Option<PathBuf>, no_config: bool) -> Result<PathBuf, PqfileError> {
    if let Some(k) = key {
        return Ok(k);
    }
    if let Some(k) = load_config(no_config)?.key {
        return Ok(k);
    }
    Err(PqfileError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "provide -k <PRIVKEY>, use --passphrase for v10 passphrase-only files, \
         or set a default `key` in the config file",
    )))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_check(
    key: Option<PathBuf>,
    passphrase_v10: bool,
    keyfile: Option<PathBuf>,
    fido2: Option<PathBuf>,
    no_config: bool,
    max_kdf_mem: u32,
    max_kdf_time: u32,
    input: String,
    parallel: bool,
    stealth: bool,
    tlock: bool,
    tlock_url: Option<String>,
    fec: bool,
    json: bool,
) -> Result<(), PqfileError> {
    let reader = open_reader(&input)?;
    let mut reader = maybe_wrap_fec(reader, fec, &input)?;

    if tlock {
        return run_check_tlock(tlock_url.as_deref(), &mut *reader, &input, json);
    }

    if stealth {
        let key_path = resolve_key_path(key, no_config)?;
        let privkey_pem = crate::io_util::read_secret_pem(&key_path)?;
        let pp = maybe_prompt_passphrase(&privkey_pem, "Enter passphrase for private key: ")?;
        let pp_str = pp.as_deref().map(|z| z.as_str());
        let mut sink = CountingSink(0);
        // decrypt_stream_stealth truncates internally, so sink.0 is already
        // the true (unpadded) plaintext byte count.
        decrypt::decrypt_stream_stealth(&privkey_pem, &mut *reader, &mut sink, pp_str)?;
        let count = sink.0;
        if json {
            println!(
                "{}",
                json_object(&[
                    kv_str("status", "ok"),
                    kv_str("input", &input),
                    kv_raw("plaintext_bytes", &count.to_string()),
                ])
            );
        } else {
            println!(
                "OK: {input} authenticated ({count} plaintext byte{})",
                if count == 1 { "" } else { "s" }
            );
        }
        return Ok(());
    }

    // Cap the reported count at the header's declared original_size, so a
    // padded file's plaintext_bytes reflects the true size, not the padded
    // physical length. No-op for non-padded files; see peek_original_size.
    let mut sink =
        pqfile::padding::TruncatingWriter::new(CountingSink(0), peek_original_size(&input));

    if passphrase_v10 {
        let pp = prompt_passphrase("Enter passphrase: ")?;
        if let Some(ref kf_path) = keyfile {
            let kf = read_keyfile(kf_path)?;
            decrypt::decrypt_stream_passphrase_keyfile_with_limits(
                pp.as_str(),
                &kf,
                max_kdf_mem,
                max_kdf_time,
                &mut *reader,
                &mut sink,
            )?;
        } else if let Some(ref fido2_path) = fido2 {
            let hmac_secret = derive_fido2_secret(fido2_path)?;
            decrypt::decrypt_stream_passphrase_fido2_with_limits(
                pp.as_str(),
                &hmac_secret,
                max_kdf_mem,
                max_kdf_time,
                &mut *reader,
                &mut sink,
            )?;
        } else {
            decrypt::decrypt_stream_passphrase_with_limits(
                pp.as_str(),
                max_kdf_mem,
                max_kdf_time,
                &mut *reader,
                &mut sink,
            )?;
        }
    } else {
        let key_path = resolve_key_path(key, no_config)?;
        let privkey_pem = crate::io_util::read_secret_pem(&key_path)?;
        let pp = maybe_prompt_passphrase(&privkey_pem, "Enter passphrase for private key: ")?;
        let pp_str = pp.as_deref().map(|z| z.as_str());
        if parallel {
            decrypt::decrypt_stream_parallel(
                &privkey_pem,
                &mut *reader,
                &mut sink,
                pp_str,
                PARALLEL_BATCH_SIZE,
            )?;
        } else {
            decrypt::decrypt_stream(&privkey_pem, &mut *reader, &mut sink, pp_str)?;
        }
    }
    let count = sink.into_inner().0;

    if json {
        println!(
            "{}",
            json_object(&[
                kv_str("status", "ok"),
                kv_str("input", &input),
                kv_raw("plaintext_bytes", &count.to_string()),
            ])
        );
    } else {
        println!(
            "OK: {input} authenticated ({count} plaintext byte{})",
            if count == 1 { "" } else { "s" }
        );
    }
    Ok(())
}

/// Always present regardless of the `tlock` feature; mirrors
/// `run_decrypt_tlock`/`derive_fido2_secret`'s uniform-call-site pattern.
fn run_check_tlock(
    #[cfg_attr(not(feature = "tlock"), allow(unused_variables))] relay_url: Option<&str>,
    #[cfg_attr(not(feature = "tlock"), allow(unused_variables))] reader: &mut dyn io::Read,
    input: &str,
    json: bool,
) -> Result<(), PqfileError> {
    #[cfg(feature = "tlock")]
    {
        if !json {
            eprintln!(
                "Fetching drand beacon signature{}...",
                relay_url.map(|u| format!(" from {u}")).unwrap_or_default()
            );
        }
        let mut sink =
            pqfile::padding::TruncatingWriter::new(CountingSink(0), peek_original_size(input));
        pqfile::tlock::decrypt_stream_tlock(relay_url, reader, &mut sink)?;
        let count = sink.into_inner().0;
        if json {
            println!(
                "{}",
                json_object(&[
                    kv_str("status", "ok"),
                    kv_str("input", input),
                    kv_raw("plaintext_bytes", &count.to_string()),
                ])
            );
        } else {
            println!(
                "OK: {input} authenticated ({count} plaintext byte{})",
                if count == 1 { "" } else { "s" }
            );
        }
        Ok(())
    }
    #[cfg(not(feature = "tlock"))]
    {
        let _ = (input, json);
        unreachable!("tlock feature disabled; --tlock CLI flag does not exist without it")
    }
}

/// `pqfile tlock round <WHEN>`: resolves a human time expression to a drand
/// round number for `encrypt --tlock-round`. Fetches only the chain's public
/// parameters (genesis time, period), never a round's own beacon.
#[cfg(feature = "tlock")]
pub(crate) fn run_tlock_round(
    when: &str,
    relay: Option<String>,
    json: bool,
) -> Result<(), PqfileError> {
    let round = pqfile::tlock::round_for_target_time(when, None, relay.as_deref())?;
    if json {
        println!(
            "{}",
            json_object(&[kv_str("status", "ok"), kv_raw("round", &round.to_string())])
        );
    } else {
        println!("{round}");
    }
    Ok(())
}

/// When `decrypt` is handed an age file, explains how to open it instead of
/// reporting a bad magic number.
pub(crate) fn age_file_hint(e: PqfileError, input: &str) -> PqfileError {
    use std::io::Read;
    if !matches!(e, PqfileError::InvalidMagic) || input == "-" {
        return e;
    }
    let mut prefix = Vec::with_capacity(64);
    let read = std::fs::File::open(input).and_then(|f| f.take(64).read_to_end(&mut prefix));
    if read.is_err() || !pqfile::age::is_age_file(&prefix) {
        return e;
    }
    let msg = if cfg!(feature = "age-files") {
        "this is an age file, not a .pqf file: decrypt it with `pqfile age decrypt -k <X-Wing key>`"
    } else {
        "this is an age file, not a .pqf file: this pqfile build can't read age files (it was          built without the `age-files` feature); use `age -d`"
    };
    PqfileError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
}
