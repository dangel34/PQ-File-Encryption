//! `migrate` (behind the `age-migrate` feature): re-encrypt classic age files
//! (X25519 or passphrase) to post-quantum X-Wing recipients, in place, via
//! `pqfile::age::migrate`.
//!
//! Each file is re-encrypted into a temporary file next to it. With
//! `--check-key`, the temporary file is decrypted again with that key and its
//! plaintext digest compared with the original's before the original is
//! replaced (an atomic rename). Any failure leaves the original untouched.

use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};

use pqfile::age::migrate::{plaintext_digest, reencrypt, OldKeys, Outcome};
use pqfile::error::PqfileError;
use zeroize::Zeroizing;

use crate::commands::age::resolve_recipients;
use crate::commands::keys::collect_all_files;
use crate::io_util::AtomicFileWriter;
use crate::json_util::{json_object, kv_raw, kv_str};
use crate::prompts::{maybe_prompt_passphrase, prompt_passphrase};

pub(crate) struct MigrateArgs {
    pub paths: Vec<PathBuf>,
    pub identities: Vec<PathBuf>,
    pub passphrase: bool,
    pub recipients: Vec<String>,
    pub check_key: Option<PathBuf>,
    pub recursive: bool,
    pub dry_run: bool,
}

enum Done {
    Migrated(u64),
    WouldMigrate(u64),
    AlreadyPostQuantum,
    NotAgeFile,
}

fn other(msg: String) -> PqfileError {
    PqfileError::Io(io::Error::other(msg))
}

pub(crate) fn run_migrate(args: MigrateArgs, json: bool) -> Result<(), PqfileError> {
    // Keys for the old files.
    let mut old = OldKeys::new();
    for path in &args.identities {
        let text = Zeroizing::new(std::fs::read_to_string(path)?);
        if old.add_identity_file(&text)? == 0 {
            return Err(other(format!(
                "'{}' holds no age identities",
                path.display()
            )));
        }
    }
    if args.passphrase {
        let pp = prompt_passphrase("Passphrase of the age files: ")?;
        old.set_passphrase(&pp);
    }
    if old.is_empty() {
        return Err(other(
            "give the old files' keys: -i IDENTITY_FILE and/or --passphrase".to_owned(),
        ));
    }

    // New recipients.
    let pems = resolve_recipients(&args.recipients)?;
    let pem_refs: Vec<&str> = pems.iter().map(String::as_str).collect();

    // Verification key. Checked once up front, so a key that can't open the
    // new files fails before any file is touched.
    let check = match &args.check_key {
        Some(path) => {
            let pem = Zeroizing::new(std::fs::read_to_string(path)?);
            let pp = maybe_prompt_passphrase(&pem, "Enter passphrase for --check-key: ")?;
            let mut probe = Vec::new();
            pqfile::age::file::encrypt(&pem_refs, &mut io::empty(), &mut probe, false)?;
            if plaintext_digest(probe.as_slice(), &pem, pp.as_ref().map(|z| z.as_str())).is_err() {
                return Err(other(format!(
                    "--check-key '{}' can't open files encrypted to the given -r recipients; \
                     it must be the private key of one of them",
                    path.display()
                )));
            }
            Some((pem, pp))
        }
        None => None,
    };
    let check_ref = check
        .as_ref()
        .map(|(pem, pp)| (pem.as_str(), pp.as_ref().map(|z| z.as_str())));

    // Files to look at: explicit paths, plus everything under directories
    // with --recursive. Collected before anything is written, so the
    // temporary files are never picked up.
    let mut files: Vec<(PathBuf, bool)> = Vec::new();
    let mut failed = 0usize;
    let mut entries: Vec<String> = Vec::new();
    let mut report_failure = |path: &Path, e: &PqfileError, entries: &mut Vec<String>| {
        failed += 1;
        if json {
            entries.push(json_object(&[
                kv_str("file", &path.to_string_lossy()),
                kv_str("status", "failed"),
                kv_raw("code", &e.code().to_string()),
                kv_str("message", &e.to_string()),
            ]));
        } else {
            eprintln!("failed: {}: {e}", path.display());
        }
    };
    for path in &args.paths {
        if path.is_dir() {
            if !args.recursive {
                let e = other("is a directory (pass --recursive to walk it)".to_owned());
                report_failure(path, &e, &mut entries);
                continue;
            }
            let mut found = Vec::new();
            if let Err(e) = collect_all_files(path, &mut found) {
                report_failure(path, &e, &mut entries);
                continue;
            }
            files.extend(found.into_iter().map(|p| (p, false)));
        } else {
            files.push((path.clone(), true));
        }
    }

    let (mut migrated, mut already_pq, mut not_age) = (0usize, 0usize, 0usize);
    for (path, explicit) in &files {
        let shown = path.to_string_lossy();
        let status = match migrate_one(path, &old, &pem_refs, check_ref, args.dry_run) {
            Err(e) => {
                report_failure(path, &e, &mut entries);
                continue;
            }
            Ok(Done::Migrated(n)) => {
                migrated += 1;
                if !json {
                    println!("migrated: {shown} ({n} bytes)");
                }
                "migrated"
            }
            Ok(Done::WouldMigrate(n)) => {
                migrated += 1;
                if !json {
                    println!("would migrate: {shown} ({n} bytes)");
                }
                "would-migrate"
            }
            Ok(Done::AlreadyPostQuantum) => {
                already_pq += 1;
                if !json {
                    println!("already post-quantum: {shown}");
                }
                "already-post-quantum"
            }
            Ok(Done::NotAgeFile) => {
                not_age += 1;
                // A directory walk meets plenty of non-age files; only name
                // the ones the user asked about.
                if !json && *explicit {
                    println!("not an age file: {shown}");
                }
                "not-age"
            }
        };
        if json {
            entries.push(json_object(&[
                kv_str("file", &shown),
                kv_str("status", status),
            ]));
        }
    }

    if json {
        println!("[{}]", entries.join(","));
    } else {
        let verb = if args.dry_run {
            "would migrate"
        } else {
            "migrated"
        };
        let verified = if args.dry_run || check_ref.is_none() {
            ""
        } else {
            ", each verified with --check-key"
        };
        eprintln!(
            "migrate: {migrated} {verb}{verified}, {already_pq} already post-quantum, \
             {not_age} not age files, {failed} failed"
        );
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(other(format!("{failed} file(s) failed to migrate")))
    }
}

fn migrate_one(
    path: &Path,
    old: &OldKeys,
    pems: &[&str],
    check: Option<(&str, Option<&str>)>,
    dry_run: bool,
) -> Result<Done, PqfileError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(other(
            "not a regular file (symlinks are not followed)".to_owned(),
        ));
    }
    let reader = BufReader::new(std::fs::File::open(path)?);
    if dry_run {
        return Ok(match reencrypt(reader, old, pems, &mut io::sink())? {
            Outcome::Migrated { plaintext_len, .. } => Done::WouldMigrate(plaintext_len),
            Outcome::AlreadyPostQuantum => Done::AlreadyPostQuantum,
            _ => Done::NotAgeFile,
        });
    }

    // Dropping `out` without commit() deletes the temporary file, so every
    // early return below leaves the original as it was.
    let mut out = AtomicFileWriter::new(path)?;
    let (len, digest) = match reencrypt(reader, old, pems, &mut out)? {
        Outcome::Migrated {
            plaintext_len,
            plaintext_digest,
            ..
        } => (plaintext_len, plaintext_digest),
        Outcome::AlreadyPostQuantum => return Ok(Done::AlreadyPostQuantum),
        _ => return Ok(Done::NotAgeFile),
    };
    out.flush()?;
    if let Some((pem, pp)) = check {
        let new = BufReader::new(std::fs::File::open(out.tmp_path())?);
        let (new_digest, new_len) = plaintext_digest(new, pem, pp).map_err(|e| {
            other(format!(
                "the new file didn't verify ({e}); the original is unchanged"
            ))
        })?;
        if new_digest != digest || new_len != len {
            return Err(other(
                "the new file's plaintext doesn't match the original's; the original is unchanged"
                    .to_owned(),
            ));
        }
    }
    // Keep the original's mode bits (on Windows the temporary file already
    // inherits the directory's ACL, as the original did).
    #[cfg(unix)]
    std::fs::set_permissions(out.tmp_path(), meta.permissions())?;
    out.commit()?;
    Ok(Done::Migrated(len))
}
