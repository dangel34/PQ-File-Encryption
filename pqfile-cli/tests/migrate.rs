//! Integration tests for `pqfile migrate` (classic age files to X-Wing).
#![cfg(feature = "age-migrate")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../pqfile/tests/data/age_migrate/"
);
const MSG: &[u8] = b"classic age file, migrate me to post-quantum\n";

fn pqfile(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqfile"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> Output {
    let out = pqfile(args);
    assert!(
        out.status.success(),
        "pqfile {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A temp dir with an X-Wing key pair in `new/` and copies of the fixtures.
struct Setup {
    tmp: TempDir,
}

impl Setup {
    fn new(fixtures: &[&str]) -> Self {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("new")).unwrap();
        fs::create_dir_all(tmp.path().join("files")).unwrap();
        ok(&["keygen", "--xwing", "--out", s(&tmp.path().join("new"))]);
        for f in fixtures {
            fs::copy(format!("{FIXTURES}{f}"), tmp.path().join("files").join(f)).unwrap();
        }
        Self { tmp }
    }
    fn files(&self) -> PathBuf {
        self.tmp.path().join("files")
    }
    fn file(&self, name: &str) -> PathBuf {
        self.files().join(name)
    }
    fn pubkey(&self) -> PathBuf {
        self.tmp.path().join("new/pubkey.pem")
    }
    fn privkey(&self) -> PathBuf {
        self.tmp.path().join("new/privkey.pem")
    }
    fn identity(&self) -> String {
        format!("{FIXTURES}classic_identity.txt")
    }
    /// Decrypts a migrated file with the new key via `age decrypt`.
    fn open(&self, name: &str) -> Vec<u8> {
        let out = self.tmp.path().join("out.bin");
        ok(&[
            "age",
            "decrypt",
            "-k",
            s(&self.privkey()),
            "-o",
            s(&out),
            "--force",
            s(&self.file(name)),
        ]);
        fs::read(out).unwrap()
    }
    fn dir_listing(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.files())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

#[test]
fn migrates_a_directory_in_place_with_verification() {
    let st = Setup::new(&[
        "classic_x25519.age",
        "classic_x25519_armored.age",
        "classic_x25519_big.age",
    ]);
    fs::write(st.file("notes.txt"), b"not encrypted").unwrap();
    let before = st.dir_listing();

    let out = ok(&[
        "--json",
        "migrate",
        "--recursive",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        "--check-key",
        s(&st.privkey()),
        s(&st.files()),
    ]);
    let json = String::from_utf8_lossy(&out.stdout);
    assert_eq!(json.matches(r#""status":"migrated""#).count(), 3, "{json}");
    assert_eq!(json.matches(r#""status":"not-age""#).count(), 1, "{json}");

    // Same files, no temporaries left behind, non-age file untouched.
    assert_eq!(st.dir_listing(), before);
    assert_eq!(fs::read(st.file("notes.txt")).unwrap(), b"not encrypted");

    // The new files open with the new key; armor is kept.
    assert_eq!(st.open("classic_x25519.age"), MSG);
    assert_eq!(st.open("classic_x25519_armored.age"), MSG);
    assert!(fs::read(st.file("classic_x25519_armored.age"))
        .unwrap()
        .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    assert_eq!(st.open("classic_x25519_big.age"), big);

    // Running again finds them already post-quantum.
    let again = ok(&[
        "migrate",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        "--no-verify",
        s(&st.file("classic_x25519.age")),
    ]);
    assert!(String::from_utf8_lossy(&again.stdout).contains("already post-quantum"));
}

#[test]
fn dry_run_writes_nothing() {
    let st = Setup::new(&["classic_x25519.age"]);
    let original = fs::read(st.file("classic_x25519.age")).unwrap();
    let out = ok(&[
        "migrate",
        "--dry-run",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        s(&st.file("classic_x25519.age")),
    ]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("would migrate"));
    assert_eq!(fs::read(st.file("classic_x25519.age")).unwrap(), original);
    assert_eq!(st.dir_listing(), ["classic_x25519.age"]);
}

#[test]
fn failures_leave_originals_untouched() {
    let st = Setup::new(&["classic_x25519.age", "classic_scrypt.age"]);
    let x = fs::read(st.file("classic_x25519.age")).unwrap();
    let sc = fs::read(st.file("classic_scrypt.age")).unwrap();

    // The scrypt file needs --passphrase; the X25519 file still migrates,
    // but the run reports the failure.
    let out = pqfile(&[
        "migrate",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        "--check-key",
        s(&st.privkey()),
        s(&st.file("classic_scrypt.age")),
        s(&st.file("classic_x25519.age")),
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("passphrase"), "{err}");
    assert!(err.contains("1 migrated"), "{err}");
    assert_eq!(fs::read(st.file("classic_scrypt.age")).unwrap(), sc);
    assert_ne!(fs::read(st.file("classic_x25519.age")).unwrap(), x);
    assert_eq!(
        st.dir_listing(),
        ["classic_scrypt.age", "classic_x25519.age"]
    );

    // An identity that doesn't match: the original stays as it is.
    let other = st.tmp.path().join("other");
    fs::create_dir_all(&other).unwrap();
    ok(&["keygen", "--xwing", "--out", s(&other)]);
    let other_id = st.tmp.path().join("other.txt");
    ok(&[
        "export-age",
        "--key",
        s(&other.join("privkey.pem")),
        "-o",
        s(&other_id),
    ]);
    fs::copy(
        format!("{FIXTURES}classic_x25519.age"),
        st.file("classic_x25519.age"),
    )
    .unwrap();
    let out = pqfile(&[
        "migrate",
        "-i",
        s(&other_id),
        "-r",
        s(&st.pubkey()),
        "--no-verify",
        s(&st.file("classic_x25519.age")),
    ]);
    assert!(!out.status.success());
    assert_eq!(fs::read(st.file("classic_x25519.age")).unwrap(), x);
    assert_eq!(
        st.dir_listing(),
        ["classic_scrypt.age", "classic_x25519.age"]
    );
}

#[test]
fn argument_checks() {
    let st = Setup::new(&["classic_x25519.age"]);
    let x = fs::read(st.file("classic_x25519.age")).unwrap();
    let f = st.file("classic_x25519.age");

    // Either --check-key or --no-verify is required.
    let out = pqfile(&[
        "migrate",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        s(&f),
    ]);
    assert!(!out.status.success());

    // A check key that isn't one of the recipients fails before any file
    // is touched.
    let other = st.tmp.path().join("other");
    fs::create_dir_all(&other).unwrap();
    ok(&["keygen", "--xwing", "--out", s(&other)]);
    let out = pqfile(&[
        "migrate",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        "--check-key",
        s(&other.join("privkey.pem")),
        s(&f),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--check-key"));
    assert_eq!(fs::read(&f).unwrap(), x);

    // No old keys at all.
    let out = pqfile(&["migrate", "-r", s(&st.pubkey()), "--no-verify", s(&f)]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--passphrase"));

    // A directory without --recursive.
    let out = pqfile(&[
        "migrate",
        "-i",
        &st.identity(),
        "-r",
        s(&st.pubkey()),
        "--no-verify",
        s(&st.files()),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--recursive"));
    assert_eq!(fs::read(&f).unwrap(), x);
}
