//! `age encrypt` / `age decrypt` (behind the `age-files` feature): read and
//! write `.age` files with X-Wing keys, via `pqfile::age::file`.

use std::path::PathBuf;

use pqfile::error::PqfileError;

use crate::io_util::{emit_json_ok, ensure_overwrite_allowed, open_reader, CliOutput};
use crate::prompts::maybe_prompt_passphrase;

/// Resolves each `-r` value to an X-Wing public key PEM: an `age1pq1…` or
/// `pqf1…` string, or a path to a public key file. A key file with a
/// `.revoked` marker next to it is refused, as `encrypt` does.
pub(crate) fn resolve_recipients(recipients: &[String]) -> Result<Vec<String>, PqfileError> {
    recipients
        .iter()
        .map(|r| {
            if pqfile::recipient_string::is_recipient_string(r) {
                pqfile::recipient_string::decode_pubkey(r)
            } else {
                let pem = std::fs::read_to_string(r)?;
                pqfile::revoke::check_not_revoked(std::path::Path::new(r), &pem)?;
                Ok(pem)
            }
        })
        .collect()
}

pub(crate) fn run_age_encrypt(
    recipients: Vec<String>,
    input: String,
    output: Option<String>,
    armor: bool,
    force: bool,
    json: bool,
) -> Result<(), PqfileError> {
    let pems = resolve_recipients(&recipients)?;
    let out = output.unwrap_or_default();
    let to_stdout = out == "-" || (out.is_empty() && input == "-");
    let out_path = if to_stdout {
        PathBuf::new()
    } else if out.is_empty() {
        PathBuf::from(format!("{input}.age"))
    } else {
        PathBuf::from(out)
    };
    ensure_overwrite_allowed(&out_path, to_stdout, force)?;

    let mut reader = open_reader(&input)?;
    let mut writer = CliOutput::new(to_stdout, &out_path)?;
    let pem_refs: Vec<&str> = pems.iter().map(String::as_str).collect();
    pqfile::age::file::encrypt(&pem_refs, &mut reader, &mut writer, armor)?;
    writer.commit()?;
    if !json && !to_stdout {
        println!("Encrypted (age): {}", out_path.display());
    }
    emit_json_ok(json, to_stdout, &out_path)
}

pub(crate) fn run_age_decrypt(
    key: PathBuf,
    input: String,
    output: Option<String>,
    force: bool,
    json: bool,
) -> Result<(), PqfileError> {
    let out = output.unwrap_or_default();
    let to_stdout = out == "-" || (out.is_empty() && input == "-");
    let out_path = if to_stdout {
        PathBuf::new()
    } else if !out.is_empty() {
        PathBuf::from(out)
    } else if let Some(stem) = input
        .len()
        .checked_sub(4)
        .filter(|&i| input.is_char_boundary(i) && input[i..].eq_ignore_ascii_case(".age"))
        .map(|i| &input[..i])
        .filter(|s| !s.is_empty())
    {
        PathBuf::from(stem)
    } else {
        return Err(PqfileError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the input doesn't end in .age, so pass -o to name the output",
        )));
    };
    ensure_overwrite_allowed(&out_path, to_stdout, force)?;

    let privkey_pem = zeroize::Zeroizing::new(std::fs::read_to_string(&key)?);
    let pp = maybe_prompt_passphrase(&privkey_pem, "Enter passphrase for private key: ")?;
    let reader = open_reader(&input)?;
    // Plaintext goes to a temporary file that is deleted unless the whole
    // file decrypts and authenticates.
    let mut writer = CliOutput::new(to_stdout, &out_path)?;
    pqfile::age::file::decrypt(
        &privkey_pem,
        pp.as_ref().map(|z| z.as_str()),
        reader,
        &mut writer,
    )?;
    writer.commit()?;
    if !json && !to_stdout {
        println!("Decrypted (age): {}", out_path.display());
    }
    emit_json_ok(json, to_stdout, &out_path)
}
