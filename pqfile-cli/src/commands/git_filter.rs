//! `pqfile git-filter`: a git clean/smudge filter that encrypts chosen paths
//! inside an otherwise plaintext repository (the git-crypt niche, post-quantum).
//!
//! ```text
//! pqfile git-filter install -k ~/.pqfile/privkey.pem
//! echo 'secrets/** filter=pqfile diff=pqfile' >> .gitattributes
//! pqfile fingerprint ... > .pqfile-recipients   # or list pubkey paths
//! ```
//!
//! * `clean` (on `git add`) encrypts stdin to the repository's recipients and
//!   needs no secret, so it also runs in CI.
//! * `smudge` (on checkout) decrypts with a private key. With no key, or a
//!   file not encrypted to this key, it leaves the ciphertext in place and
//!   warns, so a checkout never fails for lack of a key.
//! * `textconv` makes `git diff` / `git log -p` show plaintext.
//!
//! **Why a cache.** git runs `clean` again whenever a file's stat data
//! changes, and pqfile encryption is randomized, so without help an
//! untouched file would keep showing as modified. Deterministic encryption
//! would need a secret on the clean side. Instead `clean` and `smudge`
//! record, under `<git-dir>/pqfile-filter/`, the ciphertext for each path
//! together with a hash binding it to the path, the recipient set and the
//! plaintext. `clean` reuses that ciphertext when all three match. The cache
//! never leaves the machine (git does not push `.git/` contents), but it does
//! hold a hash of each plaintext, which lets someone who has the `.git`
//! folder and not the working tree check guesses of a low-entropy file. The
//! working tree holds the plaintext itself, so this only matters if `.git`
//! is copied somewhere on its own.
//!
//! Recipients come from `-r`, else the committed `.pqfile-recipients` file at
//! the repository root (one `pqf1…` string or pubkey path per line, `#`
//! comments), else the config file's default `recipient`. A committed file
//! keeps every clone encrypting to the same set. After changing it, run
//! `pqfile git-filter clear-cache` and `git add --renormalize .`.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use pqfile::error::PqfileError;
use pqfile::{decrypt, encrypt, format};
use zeroize::Zeroizing;

use crate::commands::encrypt::load_recipient_pems;
use crate::config::load_config;
use crate::io_util::{peek_original_size_from, read_secret_pem};
use crate::prompts::maybe_prompt_passphrase;

/// Committed recipient list, read from the repository root.
pub(crate) const RECIPIENTS_FILE: &str = ".pqfile-recipients";
/// Cache folder under the git directory.
const CACHE_DIR: &str = "pqfile-filter";
const CACHE_MAGIC: &[u8; 8] = b"PQFGFC01";
const TAG_CONTEXT: &str = "pqfile git-filter 2026-12-16 cache tag";
const NAME_CONTEXT: &str = "pqfile git-filter 2026-12-16 cache entry name";
const SET_CONTEXT: &str = "pqfile git-filter 2026-12-16 recipient set";

/// A growable byte buffer for plaintext that wipes every allocation it lets
/// go of (on growth, and on drop through `Zeroizing`, which clears the whole
/// capacity), unlike `Vec`, whose reallocation leaves the old contents in
/// freed memory.
struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    fn with_capacity(cap: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(cap)))
    }
}

impl Write for SecretBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needed = self.0.len().saturating_add(buf.len());
        if needed > self.0.capacity() {
            let cap = needed.max(self.0.capacity().saturating_mul(2)).max(8192);
            let mut grown = Zeroizing::new(Vec::with_capacity(cap));
            grown.extend_from_slice(&self.0);
            // The old buffer is dropped here and wiped by Zeroizing.
            self.0 = grown;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads all of `r` into a wiping buffer.
fn read_all_secret(r: &mut dyn Read) -> io::Result<SecretBuf> {
    let mut out = SecretBuf::with_capacity(0);
    let mut chunk = Zeroizing::new([0u8; 64 * 1024]);
    loop {
        match r.read(&mut chunk[..]) {
            Ok(0) => return Ok(out),
            Ok(n) => out.write_all(&chunk[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// True if `data` is a `.pqf` file: the magic plus a header that parses.
/// `clean` passes such input through rather than encrypting it twice (a
/// checkout without a key leaves ciphertext in the working tree).
fn is_pqf(data: &[u8]) -> bool {
    data.starts_with(format::MAGIC) && pqfile::inspect::inspect_stream(&mut &data[..]).is_ok()
}

fn warn(msg: &str) {
    eprintln!("pqfile git-filter: {msg}");
}

/// The recipient list, from `-r`, else `.pqfile-recipients` in the current
/// directory (git runs filters from the top of the working tree), else the
/// config file. Returns the raw entries; `None` if no source has any.
fn recipient_entries(recipients: Vec<String>, no_config: bool) -> Result<Vec<String>, PqfileError> {
    if !recipients.is_empty() {
        return Ok(recipients);
    }
    match std::fs::read_to_string(RECIPIENTS_FILE) {
        Ok(text) => {
            let entries = parse_recipients_file(&text);
            if entries.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{RECIPIENTS_FILE} lists no recipients"),
                )
                .into());
            }
            return Ok(entries);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if let Some(r) = load_config(no_config)?.recipient {
        return Ok(vec![r]);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "no recipients: pass -r, commit a {RECIPIENTS_FILE} file at the repository root, \
             or set a default `recipient` in the config file"
        ),
    )
    .into())
}

/// One recipient per line; blank lines and `#` comments are ignored, and
/// surrounding whitespace (including a CR from a CRLF checkout) is trimmed.
fn parse_recipients_file(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn resolve_recipient_pems(
    recipients: Vec<String>,
    no_config: bool,
) -> Result<Vec<String>, PqfileError> {
    // The library refuses more than 256 recipients when encrypting.
    let entries = recipient_entries(recipients, no_config)?;
    load_recipient_pems(&entries, None, None)
}

/// A hash of the recipient set, independent of order, duplicates and PEM
/// line endings (it hashes key fingerprints, not PEM text).
fn recipient_set_hash(pems: &[String]) -> [u8; 32] {
    let mut fps: Vec<String> = pems
        .iter()
        .map(|p| pqfile::keygen::fingerprint_pem(p))
        .collect();
    fps.sort();
    fps.dedup();
    let mut h = blake3::Hasher::new_derive_key(SET_CONTEXT);
    for fp in &fps {
        h.update(&(fp.len() as u64).to_le_bytes());
        h.update(fp.as_bytes());
    }
    *h.finalize().as_bytes()
}

/// Binds a cached ciphertext to the path, the recipient set and the plaintext.
fn cache_tag(path: &str, set_hash: &[u8; 32], plaintext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(TAG_CONTEXT);
    h.update(&(path.len() as u64).to_le_bytes());
    h.update(path.as_bytes());
    h.update(set_hash);
    h.update(&(plaintext.len() as u64).to_le_bytes());
    h.update(plaintext);
    *h.finalize().as_bytes()
}

/// `<git-dir>/pqfile-filter`, or `None` outside a repository.
fn cache_dir() -> Option<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let dir = String::from_utf8(out.stdout).ok()?;
    let dir = dir.trim();
    if dir.is_empty() {
        return None;
    }
    Some(Path::new(dir).join(CACHE_DIR))
}

fn cache_entry_path(dir: &Path, path: &str) -> PathBuf {
    let name = blake3::Hasher::new_derive_key(NAME_CONTEXT)
        .update(path.as_bytes())
        .finalize();
    dir.join(name.to_hex().as_str())
}

/// The cached ciphertext for `path`, if its tag matches.
fn cache_lookup(dir: &Path, path: &str, tag: &[u8; 32]) -> Option<Vec<u8>> {
    let mut entry = std::fs::read(cache_entry_path(dir, path)).ok()?;
    let head = CACHE_MAGIC.len() + 32;
    if entry.len() < head || &entry[..8] != CACHE_MAGIC || entry[8..head] != tag[..] {
        return None;
    }
    // Reuse only ciphertext that still parses as a .pqf file.
    if !is_pqf(&entry[head..]) {
        return None;
    }
    entry.drain(..head);
    Some(entry)
}

/// Records `ciphertext` for `path` under `tag`. Best effort: the cache only
/// saves work, so a failure here is not an error.
fn cache_store(dir: &Path, path: &str, tag: &[u8; 32], ciphertext: &[u8]) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let mut entry = Vec::with_capacity(CACHE_MAGIC.len() + 32 + ciphertext.len());
    entry.extend_from_slice(CACHE_MAGIC);
    entry.extend_from_slice(tag);
    entry.extend_from_slice(ciphertext);
    let _ = pqfile::atomic_output::write_atomic(&cache_entry_path(dir, path), &entry);
}

fn encrypt_to(pems: &[String], plaintext: &[u8]) -> Result<Vec<u8>, PqfileError> {
    let mut out = Vec::with_capacity(plaintext.len() + 4096);
    let size = plaintext.len() as u64;
    let mut reader = plaintext;
    if let [pem] = pems {
        encrypt::encrypt_stream(pem, size, format::CHUNK_SIZE, &mut reader, &mut out)?;
    } else {
        let refs: Vec<&str> = pems.iter().map(String::as_str).collect();
        encrypt::encrypt_stream_multi(&refs, size, &mut reader, &mut out)?;
    }
    Ok(out)
}

/// `git-filter clean <path>`: plaintext on stdin, ciphertext on stdout.
pub(crate) fn run_clean(
    path: &str,
    recipients: Vec<String>,
    no_config: bool,
) -> Result<(), PqfileError> {
    let plaintext = read_all_secret(&mut io::stdin().lock())?;
    let plaintext: &[u8] = &plaintext.0;
    let mut stdout = io::stdout().lock();
    if is_pqf(plaintext) {
        stdout.write_all(plaintext)?;
        return stdout.flush().map_err(Into::into);
    }
    let pems = resolve_recipient_pems(recipients, no_config)?;
    let tag = cache_tag(path, &recipient_set_hash(&pems), plaintext);
    let cache = cache_dir();
    if let Some(ct) = cache.as_deref().and_then(|d| cache_lookup(d, path, &tag)) {
        stdout.write_all(&ct)?;
        return stdout.flush().map_err(Into::into);
    }
    let ct = encrypt_to(&pems, plaintext)?;
    if let Some(dir) = &cache {
        cache_store(dir, path, &tag, &ct);
    }
    stdout.write_all(&ct)?;
    stdout.flush().map_err(Into::into)
}

/// Errors that mean the key itself is unusable (a configuration problem the
/// user must see), as opposed to a file this key can't open.
fn is_key_error(e: &PqfileError) -> bool {
    matches!(
        e,
        PqfileError::WrongPassphrase
            | PqfileError::PassphraseRequired
            | PqfileError::InvalidPem(_)
            | PqfileError::InvalidKeyLength { .. }
            | PqfileError::LegacyKeyFormat
            | PqfileError::Io(_)
    )
}

/// Decrypts `ciphertext` into a wiping buffer, stripping any Padmé padding.
/// `Ok(None)` if this key can't open it (not encrypted to it, damaged, or a
/// format this filter doesn't decrypt); `Err` if the key itself is unusable.
fn try_decrypt(
    privkey_pem: &str,
    passphrase: Option<&str>,
    ciphertext: &[u8],
    path: &str,
) -> Result<Option<SecretBuf>, PqfileError> {
    let limit = peek_original_size_from(&mut &ciphertext[..]);
    let cap = usize::try_from(limit)
        .unwrap_or(usize::MAX)
        .min(ciphertext.len());
    let mut sink = pqfile::padding::TruncatingWriter::new(SecretBuf::with_capacity(cap), limit);
    match decrypt::decrypt_stream(privkey_pem, &mut &ciphertext[..], &mut sink, passphrase) {
        Ok(()) => Ok(Some(sink.into_inner())),
        Err(e) if is_key_error(&e) => Err(e),
        Err(e) => {
            // A single-recipient file opened with the wrong key fails its
            // first authentication tag, the same as a damaged file.
            let why = if matches!(e, PqfileError::DecryptionFailure) {
                "not encrypted to this key, or damaged".to_owned()
            } else {
                pqfile::simple::error_message(&e)
            };
            warn(&format!("leaving {path} encrypted: {why}"));
            Ok(None)
        }
    }
}

/// A private key PEM and, if it is passphrase-protected, its passphrase.
type LoadedKey = (Zeroizing<String>, Option<Zeroizing<String>>);

/// Loads the private key for `smudge`/`textconv`: `-k`, else the config
/// file's `key`. `None` if neither is set.
fn load_key(
    key: Option<PathBuf>,
    no_config: bool,
    path: &str,
) -> Result<Option<LoadedKey>, PqfileError> {
    let Some(key_path) = key.or(load_config(no_config)?.key) else {
        return Ok(None);
    };
    let pem = read_secret_pem(&key_path)?;
    let pp = maybe_prompt_passphrase(
        &pem,
        &format!(
            "Passphrase for {} (git checkout of {path}): ",
            key_path.display()
        ),
    )?;
    Ok(Some((pem, pp)))
}

/// `git-filter smudge <path>`: ciphertext on stdin, plaintext on stdout.
pub(crate) fn run_smudge(
    path: &str,
    key: Option<PathBuf>,
    recipients: Vec<String>,
    no_config: bool,
) -> Result<(), PqfileError> {
    let mut input = Vec::new();
    io::stdin().lock().read_to_end(&mut input)?;
    let mut stdout = io::stdout().lock();
    let passthrough = |out: &mut io::StdoutLock<'_>| -> Result<(), PqfileError> {
        out.write_all(&input)?;
        out.flush().map_err(Into::into)
    };
    if !is_pqf(&input) {
        // Committed before the filter was set up, or not a pqfile file.
        return passthrough(&mut stdout);
    }
    let Some((pem, pp)) = load_key(key, no_config, path)? else {
        warn(&format!(
            "leaving {path} encrypted: no private key (pass -k in the smudge command \
             or set `key` in the config file)"
        ));
        return passthrough(&mut stdout);
    };
    let Some(plaintext) = try_decrypt(&pem, pp.as_deref().map(|s| s.as_str()), &input, path)?
    else {
        return passthrough(&mut stdout);
    };
    // Record this ciphertext so a later `clean` of the unchanged file
    // returns the committed blob instead of a fresh encryption.
    if let (Some(dir), Ok(pems)) = (cache_dir(), resolve_recipient_pems(recipients, no_config)) {
        let tag = cache_tag(path, &recipient_set_hash(&pems), &plaintext.0);
        cache_store(&dir, path, &tag, &input);
    }
    stdout.write_all(&plaintext.0)?;
    stdout.flush().map_err(Into::into)
}

/// `git-filter textconv <file>`: prints a file's plaintext for `git diff`.
/// A file that can't be decrypted prints a one-line placeholder, so a diff
/// never fails and never dumps binary ciphertext.
pub(crate) fn run_textconv(
    file: &Path,
    key: Option<PathBuf>,
    no_config: bool,
) -> Result<(), PqfileError> {
    let data = std::fs::read(file)?;
    let mut stdout = io::stdout().lock();
    if !is_pqf(&data) {
        stdout.write_all(&data)?;
        return stdout.flush().map_err(Into::into);
    }
    let shown = file.display().to_string();
    let plaintext = match load_key(key, no_config, &shown)? {
        Some((pem, pp)) => try_decrypt(&pem, pp.as_deref().map(|s| s.as_str()), &data, &shown)?,
        None => None,
    };
    match plaintext {
        Some(p) => stdout.write_all(&p.0)?,
        None => writeln!(
            stdout,
            "<pqfile: encrypted, {} bytes; no key that opens it>",
            data.len()
        )?,
    }
    stdout.flush().map_err(Into::into)
}

/// Quotes `s` for the POSIX shell git runs filter commands with.
fn sh_quote(s: &str) -> Result<String, PqfileError> {
    if s.contains('\'') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path contains a single quote, which the filter command can't carry: {s}"),
        )
        .into());
    }
    Ok(format!("'{s}'"))
}

fn git_config(key: &str, value: &str) -> Result<(), PqfileError> {
    let status = Command::new("git")
        .args(["config", "--local", key, value])
        .status()
        .map_err(|e| io::Error::new(e.kind(), format!("could not run git: {e}")))?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "`git config --local {key}` failed (is this a git repository?)"
        ))
        .into());
    }
    Ok(())
}

/// `git-filter install`: registers the filter and diff driver in this
/// repository's local git config and prints the remaining setup steps.
pub(crate) fn run_install(key: Option<PathBuf>, program: &str) -> Result<(), PqfileError> {
    let key_arg = match key {
        Some(k) => {
            let abs = std::path::absolute(&k)?;
            if !abs.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("private key not found: {}", abs.display()),
                )
                .into());
            }
            // git runs filters with sh, also on Windows, where forward
            // slashes work and backslashes would be escapes.
            let shown = abs.to_string_lossy().replace('\\', "/");
            format!(" -k {}", sh_quote(&shown)?)
        }
        None => String::new(),
    };
    let prog = if program.chars().any(|c| c.is_whitespace() || c == '\\') {
        sh_quote(&program.replace('\\', "/"))?
    } else {
        program.to_owned()
    };
    git_config(
        "filter.pqfile.clean",
        &format!("{prog} git-filter clean -- %f"),
    )?;
    git_config(
        "filter.pqfile.smudge",
        &format!("{prog} git-filter smudge{key_arg} -- %f"),
    )?;
    git_config("filter.pqfile.required", "true")?;
    git_config(
        "diff.pqfile.textconv",
        &format!("{prog} git-filter textconv{key_arg}"),
    )?;
    println!("Registered the `pqfile` filter and diff driver in .git/config.");
    println!();
    println!("Next steps:");
    println!("  1. List recipients in {RECIPIENTS_FILE} at the repository root, one");
    println!("     `pqf1...` string or pubkey path per line, and commit it.");
    println!("  2. Choose paths in .gitattributes, for example:");
    println!("       secrets/** filter=pqfile diff=pqfile");
    println!("       .env       filter=pqfile diff=pqfile");
    println!("  3. Encrypt files already committed: git add --renormalize .");
    if key_arg.is_empty() {
        println!();
        println!("No -k given: checkouts use the config file's `key`, or stay encrypted.");
    }
    Ok(())
}

/// `git-filter clear-cache`: deletes the clean/smudge cache for this clone.
pub(crate) fn run_clear_cache() -> Result<(), PqfileError> {
    let Some(dir) = cache_dir() else {
        return Err(io::Error::other("not inside a git repository").into());
    };
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => println!("Removed {}", dir.display()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => println!("No cache to remove."),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipients_file_parsing() {
        let text = "# team\r\npqf1abc  # alice\r\n\r\n  keys/bob.pem\n#only comment\n";
        assert_eq!(parse_recipients_file(text), vec!["pqf1abc", "keys/bob.pem"]);
    }

    #[test]
    fn secret_buf_grows_and_keeps_bytes() {
        let mut b = SecretBuf::with_capacity(0);
        for i in 0..20_000u32 {
            b.write_all(&i.to_le_bytes()).unwrap();
        }
        assert_eq!(b.0.len(), 80_000);
        assert_eq!(&b.0[4..8], &1u32.to_le_bytes());
    }

    #[test]
    fn cache_tag_binds_every_input() {
        let set = [1u8; 32];
        let base = cache_tag("a", &set, b"x");
        assert_ne!(base, cache_tag("b", &set, b"x"));
        assert_ne!(base, cache_tag("a", &[2u8; 32], b"x"));
        assert_ne!(base, cache_tag("a", &set, b"y"));
        // Length prefixes keep (path, plaintext) splits apart.
        assert_ne!(cache_tag("ab", &set, b"c"), cache_tag("a", &set, b"bc"));
    }

    #[test]
    fn sh_quote_refuses_single_quote() {
        assert_eq!(sh_quote("/a b/c").unwrap(), "'/a b/c'");
        assert!(sh_quote("it's").is_err());
    }
}
