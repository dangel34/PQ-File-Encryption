use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use crate::encrypt;
use crate::error::PqfileError;
use crate::format::CHUNK_SIZE;
use crate::reader::PqfReader;

// Inner plaintext payload magic + version.
const PQFA_MAGIC: &[u8; 4] = b"PQFA";
const PQFA_VERSION: u8 = 1;

// Entry manifest header per file:
//   path_len: u16 LE
//   path:     [u8; path_len]  (UTF-8)
//   size:     u64 LE
//   mtime:    i64 LE          (Unix seconds, 0 if unavailable)
//   mode:     u32 LE          (Unix permissions, 0 on Windows)

/// Metadata for a single file in the archive.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    /// Relative path stored in the archive.
    pub path: String,
    /// Uncompressed size of the file in bytes.
    pub file_size: u64,
    /// Last-modification time as Unix seconds; 0 if unavailable.
    pub mtime_secs: i64,
    /// Unix permission bits; 0 on Windows.
    pub mode: u32,
}

/// Create an encrypted archive from a list of `(path_in_archive, source_path)` pairs.
///
/// Writes a standard `.pqf` stream to `writer` whose plaintext payload begins with
/// a `PQFA` header and manifest, followed by concatenated file contents.
#[must_use = "archive creation result must be checked for errors"]
pub fn create(
    pubkey_pem: &str,
    entries: &[(String, PathBuf)],
    writer: &mut dyn Write,
) -> Result<(), PqfileError> {
    // Collect metadata
    let mut manifest: Vec<ArchiveEntry> = Vec::with_capacity(entries.len());
    let mut total_size: u64 = 0;

    for (archive_path, src) in entries {
        let meta = std::fs::metadata(src)?;
        let file_size = meta.len();
        let mtime_secs = mtime_unix(&meta);
        let mode = unix_mode(&meta);
        let path_bytes = archive_path.as_bytes();
        if path_bytes.len() > u16::MAX as usize {
            return Err(bad_arg("archive entry path too long (> 65535 bytes)"));
        }
        manifest.push(ArchiveEntry {
            path: archive_path.clone(),
            file_size,
            mtime_secs,
            mode,
        });
        total_size += file_size;
    }

    // Serialize the manifest header
    let header_bytes = serialize_manifest(&manifest)?;
    let combined_size = header_bytes.len() as u64 + total_size;

    // Build a chain: header bytes → file 1 → file 2 → …
    let header_reader = Cursor::new(header_bytes);
    let mut chain: Box<dyn Read> = Box::new(header_reader);
    for (_, src) in entries {
        let f = std::fs::File::open(src)?;
        chain = Box::new(chain.chain(io::BufReader::new(f)));
    }

    encrypt::encrypt_stream(pubkey_pem, combined_size, CHUNK_SIZE, &mut chain, writer)
}

/// Extract a `.pqf` archive into `out_dir`, creating subdirectories as needed.
///
/// Each AEAD chunk is authenticated before its plaintext bytes are passed to
/// the file writer, but authentication is per-chunk rather than per-file. If
/// a crafted or truncated archive causes an authentication failure mid-stream,
/// partially-written files may already exist on disk. For security-sensitive
/// use cases prefer [`extract_to_memory`], which returns data only after the
/// entire decryption succeeds.
///
/// Existing files at an entry's destination are overwritten (but never
/// through a symlink: see [`extract_with_options`]). Use
/// [`extract_with_options`] with `overwrite = false` to refuse instead, which
/// is the right default when the archive comes from an untrusted sender.
#[must_use = "extracted file paths must be used"]
pub fn extract<R: Read>(
    privkey_pem: &str,
    reader: R,
    out_dir: &Path,
    passphrase: Option<&str>,
) -> Result<Vec<PathBuf>, PqfileError> {
    extract_with_options(privkey_pem, reader, out_dir, passphrase, true)
}

/// Like [`extract`], with control over what happens when an entry's
/// destination already exists.
///
/// Anyone holding the recipient's public key can build an archive, so entry
/// names are attacker-chosen. Regardless of `overwrite`, extraction refuses
/// to write through a symlink, either at the destination itself or at any
/// directory between `out_dir` and it, so an archive cannot redirect a write
/// outside `out_dir` via a symlink already present there. With
/// `overwrite = false`, an existing destination file is an error
/// ([`std::io::ErrorKind::AlreadyExists`]) and new files are created with
/// exclusive-create semantics.
#[must_use = "extracted file paths must be used"]
pub fn extract_with_options<R: Read>(
    privkey_pem: &str,
    reader: R,
    out_dir: &Path,
    passphrase: Option<&str>,
    overwrite: bool,
) -> Result<Vec<PathBuf>, PqfileError> {
    let mut pqf = PqfReader::new(reader, privkey_pem, passphrase)?;

    // Read and verify PQFA header
    let manifest = read_manifest(&mut pqf)?;

    // Extract each entry
    let mut written = Vec::with_capacity(manifest.len());
    let mut buf = vec![0u8; CHUNK_SIZE];

    // Reject duplicate entry paths up front (compared case-insensitively, so
    // `a` and `A` cannot silently replace each other on Windows/macOS).
    {
        let mut seen = std::collections::HashSet::with_capacity(manifest.len());
        for entry in &manifest {
            let key = safe_dest(Path::new(""), &entry.path)?
                .to_string_lossy()
                .to_lowercase();
            if !seen.insert(key) {
                return Err(bad_arg(&format!(
                    "archive contains duplicate entry '{}'",
                    entry.path
                )));
            }
        }
    }

    for entry in &manifest {
        let dest = safe_dest(out_dir, &entry.path)?;
        let mut out_file = open_entry_dest(out_dir, &dest, overwrite)?;
        let mut remaining = entry.file_size;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = pqf.read(&mut buf[..to_read]).map_err(PqfileError::Io)?;
            if n == 0 {
                return Err(PqfileError::DecryptionFailure);
            }
            out_file.write_all(&buf[..n]).map_err(PqfileError::Io)?;
            remaining -= n as u64;
        }
        // Restore mtime while the file is still open.
        if entry.mtime_secs > 0 {
            if let Some(ts) = std::time::SystemTime::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(entry.mtime_secs as u64))
            {
                let _ = out_file.set_times(std::fs::FileTimes::new().set_modified(ts));
            }
        }
        // Close before touching permissions. (On wasm32 `File` has no Drop
        // impl, so clippy flags the drop there; it is still needed natively.)
        #[cfg_attr(target_arch = "wasm32", allow(clippy::drop_non_drop))]
        drop(out_file);
        // Restore Unix permissions (no-op on other platforms).
        #[cfg(unix)]
        if entry.mode != 0 {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &dest,
                std::fs::Permissions::from_mode(entry.mode & 0o777),
            );
        }
        written.push(dest);
    }

    Ok(written)
}

/// List the archive manifest without decrypting file contents.
#[must_use = "archive manifest must be used"]
pub fn list<R: Read>(
    privkey_pem: &str,
    reader: R,
    passphrase: Option<&str>,
) -> Result<Vec<ArchiveEntry>, PqfileError> {
    let mut pqf = PqfReader::new(reader, privkey_pem, passphrase)?;
    read_manifest(&mut pqf)
}

/// Decrypt an archive and return all file contents in memory as `(path, data)` pairs.
///
/// Equivalent to [`extract`] but writes into `Vec<u8>` buffers rather than to disk.
/// Useful when no filesystem is available (e.g., WASM builds).
#[must_use = "extracted data must be used"]
pub fn extract_to_memory<R: Read>(
    privkey_pem: &str,
    reader: R,
    passphrase: Option<&str>,
) -> Result<Vec<(String, Vec<u8>)>, PqfileError> {
    let mut pqf = PqfReader::new(reader, privkey_pem, passphrase)?;
    let manifest = read_manifest(&mut pqf)?;
    let mut result = Vec::with_capacity(manifest.len());
    let mut buf = vec![0u8; CHUNK_SIZE];
    // Cap pre-allocation hint to 64 MiB per entry so a crafted (but AEAD-valid)
    // archive cannot force an OOM via a large file_size field before any bytes arrive.
    const MAX_PREALLOC: u64 = 64 * 1024 * 1024;
    for entry in &manifest {
        let mut data = Vec::with_capacity(entry.file_size.min(MAX_PREALLOC) as usize);
        let mut remaining = entry.file_size;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = pqf.read(&mut buf[..to_read]).map_err(PqfileError::Io)?;
            if n == 0 {
                return Err(PqfileError::DecryptionFailure);
            }
            data.extend_from_slice(&buf[..n]);
            remaining -= n as u64;
        }
        result.push((entry.path.clone(), data));
    }
    Ok(result)
}

/// Create an archive from in-memory file data as `(path_in_archive, data)` pairs.
///
/// Unlike [`create`], this variant does not require files to exist on disk and
/// works on all platforms including WASM.
#[must_use = "archive creation result must be checked for errors"]
pub fn create_from_memory(
    pubkey_pem: &str,
    entries: &[(String, Vec<u8>)],
    writer: &mut dyn Write,
) -> Result<(), PqfileError> {
    let manifest: Vec<ArchiveEntry> = entries
        .iter()
        .map(|(path, data)| ArchiveEntry {
            path: path.clone(),
            file_size: data.len() as u64,
            mtime_secs: 0,
            mode: 0,
        })
        .collect();

    let header_bytes = serialize_manifest(&manifest)?;
    let total_size =
        header_bytes.len() as u64 + entries.iter().map(|(_, d)| d.len() as u64).sum::<u64>();

    // Build a single contiguous payload buffer (header + all file data) so that
    // encrypt_stream receives a plain slice rather than a boxed chain of cloned Cursors.
    // This avoids one heap allocation per entry without increasing total memory use.
    let mut payload = Vec::with_capacity(total_size.min(256 * 1024 * 1024) as usize);
    payload.extend_from_slice(&header_bytes);
    for (_, data) in entries {
        payload.extend_from_slice(data);
    }

    crate::encrypt::encrypt_stream(
        pubkey_pem,
        total_size,
        CHUNK_SIZE,
        &mut payload.as_slice(),
        writer,
    )
}

// ── Manifest serialization ────────────────────────────────────────────────────

fn serialize_manifest(entries: &[ArchiveEntry]) -> Result<Vec<u8>, PqfileError> {
    let mut out = Vec::new();
    out.extend_from_slice(PQFA_MAGIC);
    out.push(PQFA_VERSION);
    let count = entries.len() as u32;
    out.extend_from_slice(&count.to_le_bytes());
    for e in entries {
        let path_bytes = e.path.as_bytes();
        out.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(&e.file_size.to_le_bytes());
        out.extend_from_slice(&e.mtime_secs.to_le_bytes());
        out.extend_from_slice(&e.mode.to_le_bytes());
    }
    Ok(out)
}

fn read_manifest<R: Read>(reader: &mut R) -> Result<Vec<ArchiveEntry>, PqfileError> {
    // Magic
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).map_err(io_err)?;
    if &magic != PQFA_MAGIC {
        return Err(PqfileError::InvalidPem(
            "not a pqfile archive (missing PQFA magic)".into(),
        ));
    }
    // Version
    let mut ver = [0u8; 1];
    reader.read_exact(&mut ver).map_err(io_err)?;
    if ver[0] != PQFA_VERSION {
        return Err(PqfileError::UnsupportedVersion(ver[0]));
    }
    // Entry count
    let mut count_bytes = [0u8; 4];
    reader.read_exact(&mut count_bytes).map_err(io_err)?;
    let count = u32::from_le_bytes(count_bytes) as usize;
    const MAX_ARCHIVE_ENTRIES: usize = 65536;
    if count > MAX_ARCHIVE_ENTRIES {
        return Err(PqfileError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("archive entry count {count} exceeds maximum ({MAX_ARCHIVE_ENTRIES})"),
        )));
    }

    let mut entries = Vec::with_capacity(count);
    let mut total_declared_size: u64 = 0;
    for _ in 0..count {
        let mut pl = [0u8; 2];
        reader.read_exact(&mut pl).map_err(io_err)?;
        let path_len = u16::from_le_bytes(pl) as usize;
        let mut path_bytes = vec![0u8; path_len];
        reader.read_exact(&mut path_bytes).map_err(io_err)?;
        let path = String::from_utf8(path_bytes)
            .map_err(|_| PqfileError::InvalidPem("archive path is not valid UTF-8".into()))?;

        let mut size_bytes = [0u8; 8];
        reader.read_exact(&mut size_bytes).map_err(io_err)?;
        let file_size = u64::from_le_bytes(size_bytes);
        if file_size > crate::format::MAX_ORIGINAL_SIZE {
            return Err(PqfileError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "archive entry file_size {file_size} exceeds maximum ({})",
                    crate::format::MAX_ORIGINAL_SIZE
                ),
            )));
        }
        // Cap the running total so a crafted manifest with many valid-looking
        // entries cannot force an unbounded extraction.
        total_declared_size = total_declared_size.saturating_add(file_size);
        if total_declared_size > crate::format::MAX_ORIGINAL_SIZE {
            return Err(PqfileError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "archive total declared size exceeds maximum ({})",
                    crate::format::MAX_ORIGINAL_SIZE
                ),
            )));
        }

        let mut mtime_bytes = [0u8; 8];
        reader.read_exact(&mut mtime_bytes).map_err(io_err)?;
        let mtime_secs = i64::from_le_bytes(mtime_bytes);

        let mut mode_bytes = [0u8; 4];
        reader.read_exact(&mut mode_bytes).map_err(io_err)?;
        let mode = u32::from_le_bytes(mode_bytes);

        entries.push(ArchiveEntry {
            path,
            file_size,
            mtime_secs,
            mode,
        });
    }
    Ok(entries)
}

// ── Path safety ───────────────────────────────────────────────────────────────

/// Returns `true` if `name` is a Windows reserved device name (CON, NUL, AUX, PRN,
/// CONIN$, CONOUT$, COM1-COM9, LPT1-LPT9, and the superscript COM¹-³/LPT¹-³).
/// On Windows, creating files with these names causes I/O to be redirected to
/// system devices rather than regular files.
fn is_windows_device_name(name: &std::ffi::OsStr) -> bool {
    let s = match name.to_str() {
        Some(s) => s.to_ascii_uppercase(),
        None => return false,
    };
    // Match the way Win32 resolves device names: anything from the first `.`
    // or `:` is ignored ("NUL.txt", "CON:x" are devices), and so are trailing
    // spaces ("NUL ", "NUL .txt").
    let base = s
        .split(['.', ':'])
        .next()
        .unwrap_or(&s)
        .trim_end_matches(' ');
    match base {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        // `strip_prefix` on an ASCII prefix never splits a character, so
        // non-ASCII names like "ab\u{e9}" are safe here (an earlier byte-index
        // split panicked on them; found by fuzz_archive_manifest).
        b => b
            .strip_prefix("COM")
            .or_else(|| b.strip_prefix("LPT"))
            .is_some_and(|n| {
                matches!(n, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
                    || matches!(n, "\u{b9}" | "\u{b2}" | "\u{b3}")
            }),
    }
}

/// Windows-only name rules: a `:` names an NTFS alternate data stream
/// ("report.txt:hidden") or a device suffix, and Win32 silently drops
/// trailing dots and spaces, so "a.txt." would land on "a.txt" and slip past
/// the duplicate-entry check. Elsewhere these are ordinary filename bytes.
#[cfg(windows)]
fn is_windows_unsafe_name(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    s.contains(':') || s.ends_with('.') || s.ends_with(' ')
}

/// Resolve `archive_path` inside `base`, rejecting path traversal attempts and
/// Windows reserved device names.
fn safe_dest(base: &Path, archive_path: &str) -> Result<PathBuf, PqfileError> {
    // Strip leading slashes and reject ".." components
    let mut dest = base.to_path_buf();
    for component in Path::new(archive_path).components() {
        match component {
            std::path::Component::Normal(c) => {
                if is_windows_device_name(c) {
                    return Err(bad_arg(&format!(
                        "archive entry '{archive_path}' contains a Windows reserved device name"
                    )));
                }
                #[cfg(windows)]
                if is_windows_unsafe_name(c) {
                    return Err(bad_arg(&format!(
                        "archive entry '{archive_path}' contains a ':' or a trailing dot or space, which Windows does not store as written"
                    )));
                }
                // A drive prefix is only recognised at the start of a path,
                // so on Windows "ok/C:x" yields Normal("C:x"), and pushing a
                // prefixed path *replaces* `dest` instead of appending to it
                // (escaping `base`; found by fuzz_archive_manifest). Accept
                // a component only if it parses on its own as one plain name.
                let mut alone = Path::new(c).components();
                let plain = matches!(
                    (alone.next(), alone.next()),
                    (Some(std::path::Component::Normal(n)), None) if n == c
                );
                if !plain {
                    return Err(bad_arg(&format!(
                        "archive entry '{archive_path}' contains unsafe path component"
                    )));
                }
                dest.push(c);
            }
            std::path::Component::CurDir => {}
            _ => {
                return Err(bad_arg(&format!(
                    "archive entry '{archive_path}' contains unsafe path component"
                )))
            }
        }
    }
    Ok(dest)
}

/// Create the parent directories of `dest` (below `base`) and open `dest`
/// for writing, refusing to traverse or write through any symlink below
/// `base`. `base` itself is caller-chosen and is trusted as given.
fn open_entry_dest(
    base: &Path,
    dest: &Path,
    overwrite: bool,
) -> Result<std::fs::File, PqfileError> {
    std::fs::create_dir_all(base)?;
    let rel = dest
        .strip_prefix(base)
        .map_err(|_| bad_arg("archive entry escapes the output directory"))?;
    let mut cur = base.to_path_buf();
    let mut components = rel.components().peekable();
    while let Some(c) = components.next() {
        cur.push(c);
        let is_last = components.peek().is_none();
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(bad_arg(&format!(
                    "refusing to extract through symlink '{}'",
                    cur.display()
                )));
            }
            Ok(m) if !is_last && !m.is_dir() => {
                return Err(bad_arg(&format!(
                    "archive entry path component '{}' is not a directory",
                    cur.display()
                )));
            }
            Ok(_) if is_last && !overwrite => {
                return Err(PqfileError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "'{}' already exists (pass --force to overwrite)",
                        cur.display()
                    ),
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !is_last {
                    std::fs::create_dir(&cur)?;
                }
            }
            Err(e) => return Err(PqfileError::Io(e)),
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    Ok(opts.open(dest)?)
}

// ── Platform helpers ──────────────────────────────────────────────────────────

#[cfg(unix)]
fn mtime_unix(meta: &std::fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    meta.mtime()
}

#[cfg(not(unix))]
fn mtime_unix(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn unix_mode(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.mode()
}

#[cfg(not(unix))]
fn unix_mode(_meta: &std::fs::Metadata) -> u32 {
    0o644
}

fn bad_arg(msg: &str) -> PqfileError {
    PqfileError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
}

fn io_err(e: io::Error) -> PqfileError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        PqfileError::DecryptionFailure
    } else {
        PqfileError::Io(e)
    }
}

// ── Fuzzing entry points ──────────────────────────────────────────────────────
// Compiled only under `cargo fuzz` (RUSTFLAGS --cfg fuzzing), so they never
// appear in the published API. The manifest is only ever parsed from
// authenticated plaintext, so going through a real encrypt/decrypt per exec
// would spend nearly all fuzz time in ML-KEM and AEAD rather than in the
// parser. These hand the parser raw bytes instead.

/// Parses a manifest from the start of `data` and returns it together with
/// how many bytes it consumed.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_read_manifest(data: &[u8]) -> Result<(Vec<ArchiveEntry>, usize), PqfileError> {
    let mut rest = data;
    let entries = read_manifest(&mut rest)?;
    Ok((entries, data.len() - rest.len()))
}

#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_serialize_manifest(entries: &[ArchiveEntry]) -> Result<Vec<u8>, PqfileError> {
    serialize_manifest(entries)
}

#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_safe_dest(base: &Path, archive_path: &str) -> Result<PathBuf, PqfileError> {
    safe_dest(base, archive_path)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::keygen_bytes;
    use tempfile::tempdir;

    fn make_entries(dir: &Path, files: &[(&str, &[u8])]) -> Vec<(String, PathBuf)> {
        files
            .iter()
            .map(|(name, data)| {
                let p = dir.join(name);
                std::fs::write(&p, data).unwrap();
                (name.to_string(), p)
            })
            .collect()
    }

    fn mem_archive(pub_pem: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let entries: Vec<(String, Vec<u8>)> = files
            .iter()
            .map(|(n, d)| (n.to_string(), d.to_vec()))
            .collect();
        let mut out = Vec::new();
        create_from_memory(pub_pem, &entries, &mut out).unwrap();
        out
    }

    #[test]
    fn extract_without_overwrite_refuses_existing_file() {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let archive = mem_archive(&pub_pem, &[(".ssh/authorized_keys", b"attacker")]);
        let out = tempdir().unwrap();
        std::fs::create_dir(out.path().join(".ssh")).unwrap();
        std::fs::write(out.path().join(".ssh/authorized_keys"), b"original").unwrap();

        let err = extract_with_options(&priv_pem, archive.as_slice(), out.path(), None, false)
            .unwrap_err();
        assert!(matches!(err, PqfileError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(
            std::fs::read(out.path().join(".ssh/authorized_keys")).unwrap(),
            b"original"
        );
        // Explicit overwrite still works.
        extract_with_options(&priv_pem, archive.as_slice(), out.path(), None, true).unwrap();
        assert_eq!(
            std::fs::read(out.path().join(".ssh/authorized_keys")).unwrap(),
            b"attacker"
        );
    }

    #[test]
    fn extract_rejects_duplicate_entries() {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        for dup in ["./x", "X"] {
            let archive = mem_archive(&pub_pem, &[("x", b"first"), (dup, b"second")]);
            let out = tempdir().unwrap();
            let err = extract(&priv_pem, archive.as_slice(), out.path(), None).unwrap_err();
            assert!(err.to_string().contains("duplicate"), "{dup}: {err}");
            assert!(!out.path().join("x").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn extract_refuses_to_write_through_symlinks() {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let outside = tempdir().unwrap();
        let out = tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), out.path().join("dir")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("f"), out.path().join("file")).unwrap();

        for name in ["dir/payload", "file"] {
            let archive = mem_archive(&pub_pem, &[(name, b"x")]);
            // Even in overwrite mode.
            assert!(extract(&priv_pem, archive.as_slice(), out.path(), None).is_err());
        }
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[test]
    fn archive_roundtrip_single_file() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let entries = make_entries(tmp.path(), &[("hello.txt", b"hello world")]);

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let paths = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None).unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(std::fs::read(&paths[0]).unwrap(), b"hello world");
    }

    #[test]
    fn archive_roundtrip_multiple_files() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let files: Vec<(&str, &[u8])> = vec![
            ("a.txt", b"file a content"),
            ("b.bin", &[0xDE, 0xAD, 0xBE, 0xEF]),
            ("c.txt", b"another file"),
        ];
        let entries = make_entries(tmp.path(), &files);

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let paths = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None).unwrap();
        assert_eq!(paths.len(), 3);
        assert_eq!(std::fs::read(&paths[0]).unwrap(), b"file a content");
        assert_eq!(std::fs::read(&paths[1]).unwrap(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(std::fs::read(&paths[2]).unwrap(), b"another file");
    }

    #[test]
    fn archive_empty_file() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let entries = make_entries(tmp.path(), &[("empty.dat", b"")]);

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let paths = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None).unwrap();
        assert_eq!(std::fs::read(&paths[0]).unwrap(), b"");
    }

    #[test]
    fn archive_list_without_extracting() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let entries = make_entries(tmp.path(), &[("foo.txt", b"foo"), ("bar.txt", b"bar")]);

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let manifest = list(&priv_pem, archive_bytes.as_slice(), None).unwrap();
        assert_eq!(manifest.len(), 2);
        assert_eq!(manifest[0].path, "foo.txt");
        assert_eq!(manifest[0].file_size, 3);
        assert_eq!(manifest[1].path, "bar.txt");
    }

    #[test]
    fn archive_subdirectory_entries() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        std::fs::create_dir(tmp.path().join("sub")).unwrap();
        let src = tmp.path().join("sub").join("nested.txt");
        std::fs::write(&src, b"nested content").unwrap();
        let entries = vec![("sub/nested.txt".to_string(), src)];

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let paths = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None).unwrap();
        assert_eq!(std::fs::read(&paths[0]).unwrap(), b"nested content");
        assert!(paths[0].ends_with("sub/nested.txt") || paths[0].ends_with("sub\\nested.txt"));
    }

    #[test]
    fn archive_path_traversal_rejected() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let src = tmp.path().join("evil.txt");
        std::fs::write(&src, b"evil").unwrap();
        let entries = vec![("../outside.txt".to_string(), src)];

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let result = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None);
        assert!(result.is_err(), "path traversal should be rejected");
    }

    #[test]
    fn archive_large_file_multi_chunk() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let big: Vec<u8> = (0u8..=255).cycle().take(CHUNK_SIZE * 3 + 7).collect();
        let entries = make_entries(tmp.path(), &[("big.bin", &big)]);

        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let paths = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None).unwrap();
        assert_eq!(std::fs::read(&paths[0]).unwrap(), big);
    }

    #[test]
    fn archive_rejects_oversized_file_size_entry() {
        // Craft a manifest with file_size > MAX_ORIGINAL_SIZE (1 TiB).
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let oversized: u64 = crate::format::MAX_ORIGINAL_SIZE + 1;

        // Build a raw PQFA payload with the bad file_size field.
        let mut manifest = Vec::new();
        manifest.extend_from_slice(b"PQFA"); // magic
        manifest.push(1u8); // version
        manifest.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
                                                         // entry: path_len=8, path="evil.txt", file_size=oversized, mtime=0, mode=0
        manifest.extend_from_slice(&8u16.to_le_bytes());
        manifest.extend_from_slice(b"evil.txt");
        manifest.extend_from_slice(&oversized.to_le_bytes());
        manifest.extend_from_slice(&0i64.to_le_bytes());
        manifest.extend_from_slice(&0u32.to_le_bytes());

        let mut archive_bytes = Vec::new();
        crate::encrypt::encrypt_stream(
            &pub_pem,
            manifest.len() as u64,
            CHUNK_SIZE,
            &mut manifest.as_slice(),
            &mut archive_bytes,
        )
        .unwrap();

        let out_dir = tempdir().unwrap();
        let result = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None);
        assert!(result.is_err(), "oversized file_size should be rejected");
    }

    #[test]
    fn is_windows_device_name_detects_reserved_names() {
        use super::is_windows_device_name;
        use std::ffi::OsStr;
        for name in &[
            "CON",
            "NUL",
            "AUX",
            "PRN",
            "COM1",
            "COM9",
            "LPT1",
            "LPT9",
            "con",
            "NUL.txt",
            "NUL ",
            "NUL .txt",
            "CON:",
            "AUX:foo",
            "CONIN$",
            "conout$.log",
            "COM\u{b9}",
            "LPT\u{b3}.dat",
        ] {
            assert!(
                is_windows_device_name(OsStr::new(name)),
                "{name} should be detected"
            );
        }
        for name in &[
            "file.txt",
            "data",
            "COM0",
            "LPT0",
            "CONSOLE",
            "NULL",
            // Non-ASCII 4-byte names used to panic (split inside a char).
            "ab\u{e9}",
            "\u{e9}\u{e9}",
            "CO\u{e9}",
            "\u{1f600}",
            "COM\u{b4}",
            "COM10",
            "LPT",
            " NUL",
        ] {
            assert!(
                !is_windows_device_name(OsStr::new(name)),
                "{name} should not be detected"
            );
        }
    }

    #[test]
    fn archive_rejects_windows_device_name_in_path() {
        // safe_dest should reject Windows device names regardless of platform.
        use super::safe_dest;
        use std::path::Path;
        let base = Path::new("/tmp/out");
        assert!(safe_dest(base, "NUL").is_err());
        assert!(safe_dest(base, "CON").is_err());
        assert!(safe_dest(base, "COM1").is_err());
        assert!(safe_dest(base, "subdir/NUL").is_err());
        // Normal names are still allowed.
        assert!(safe_dest(base, "normal.txt").is_ok());
        assert!(safe_dest(base, "subdir/file.dat").is_ok());
    }

    #[test]
    fn safe_dest_windows_stream_and_trailing_dot_rules() {
        use super::safe_dest;
        use std::path::Path;
        let base = Path::new("out-root");
        for name in [
            "report.txt:hidden",
            "a/x.exe:Zone.Identifier",
            "a.txt.",
            "dir /f",
            "a.txt ",
        ] {
            #[cfg(windows)]
            assert!(
                safe_dest(base, name).is_err(),
                "{name:?} must be refused on Windows"
            );
            #[cfg(not(windows))]
            assert!(
                safe_dest(base, name).is_ok(),
                "{name:?} is an ordinary name off Windows"
            );
        }
    }

    #[test]
    fn safe_dest_never_escapes_via_a_drive_prefix_component() {
        // On Windows "ok/C:x" parses as [Normal("ok"), Normal("C:x")], and
        // pushing "C:x" used to replace the whole destination path.
        use super::safe_dest;
        use std::path::Path;
        let base = Path::new("out-root");
        for name in ["ok/C:evil", "ok/c:..", "a/b/Z:x/y", "ok/C:\u{e9}.."] {
            if let Ok(dest) = safe_dest(base, name) {
                assert!(
                    dest.starts_with(base),
                    "{name:?} resolved outside the root: {dest:?}"
                );
                #[cfg(windows)]
                panic!("{name:?} must be refused on Windows, got {dest:?}");
            }
        }
    }

    #[test]
    fn extract_refuses_drive_prefix_entry_and_writes_only_inside() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let mut archive = Vec::new();
        create_from_memory(
            &pub_pem,
            &[("ok/C:pqfile-escape-test".to_string(), b"x".to_vec())],
            &mut archive,
        )
        .unwrap();
        let out = tmp.path().join("out");
        let result = extract(&priv_pem, archive.as_slice(), &out, None);
        if cfg!(windows) {
            assert!(result.is_err(), "drive-prefix entry must be refused");
        } else {
            // A colon is an ordinary file-name byte elsewhere.
            for path in result.unwrap() {
                assert!(path.starts_with(&out), "{path:?} escaped {out:?}");
            }
        }
    }

    #[test]
    fn archive_extract_restores_mtime() {
        let tmp = tempdir().unwrap();
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let src = tmp.path().join("timed.txt");
        std::fs::write(&src, b"data").unwrap();

        // Set a known mtime (2020-01-01 00:00:00 UTC).
        let known_secs: i64 = 1577836800;
        let known_ts =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(known_secs as u64);
        std::fs::File::options()
            .write(true)
            .open(&src)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(known_ts))
            .unwrap();

        let entries = vec![("timed.txt".to_string(), src)];
        let mut archive_bytes = Vec::new();
        create(&pub_pem, &entries, &mut archive_bytes).unwrap();

        let out_dir = tempdir().unwrap();
        let paths = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None).unwrap();

        let extracted_mtime = std::fs::metadata(&paths[0])
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(
            extracted_mtime, known_secs as u64,
            "mtime should be restored after extract"
        );
    }

    #[test]
    fn archive_rejects_manifest_whose_aggregate_size_exceeds_max() {
        // Craft a manifest where each entry's file_size is valid but their
        // sum exceeds MAX_ORIGINAL_SIZE. The aggregate guard should fire.
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let per_entry: u64 = crate::format::MAX_ORIGINAL_SIZE / 2 + 1;

        // Two entries each claiming (MAX/2 + 1) bytes: total > MAX.
        let mut manifest = Vec::new();
        manifest.extend_from_slice(b"PQFA");
        manifest.push(1u8);
        manifest.extend_from_slice(&2u32.to_le_bytes()); // 2 entries
        for name in &[b"a.txt" as &[u8], b"b.txt"] {
            manifest.extend_from_slice(&(name.len() as u16).to_le_bytes());
            manifest.extend_from_slice(name);
            manifest.extend_from_slice(&per_entry.to_le_bytes());
            manifest.extend_from_slice(&0i64.to_le_bytes());
            manifest.extend_from_slice(&0u32.to_le_bytes());
        }

        let mut archive_bytes = Vec::new();
        crate::encrypt::encrypt_stream(
            &pub_pem,
            manifest.len() as u64,
            CHUNK_SIZE,
            &mut manifest.as_slice(),
            &mut archive_bytes,
        )
        .unwrap();

        let out_dir = tempdir().unwrap();
        let result = extract(&priv_pem, archive_bytes.as_slice(), out_dir.path(), None);
        assert!(
            result.is_err(),
            "aggregate file_size exceeding MAX_ORIGINAL_SIZE must be rejected"
        );
    }
}
