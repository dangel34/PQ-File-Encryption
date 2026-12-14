//! Integration tests for age key interop: `export-age`, `import-key` with an
//! age identity, and `age1pq1…` recipients on `encrypt -r` / `fingerprint`.

use std::fs;
use std::process::{Command, Output};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqfile")
}

fn run(args: &[&str]) -> Output {
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "pqfile {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn age_recipient_from(identity_file: &str) -> String {
    identity_file
        .lines()
        .find_map(|l| l.strip_prefix("# public key: "))
        .expect("identity file has a public key comment")
        .to_owned()
}

#[test]
fn export_import_and_encrypt_to_age_recipient() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let a = dir.join("a");
    let b = dir.join("b");
    let a_s = a.to_str().unwrap();
    fs::create_dir_all(&a).unwrap();

    run(&["keygen", "--xwing", "--out", a_s]);
    let a_priv = a.join("privkey.pem");

    // Export to an age identity file.
    let id_path = dir.join("identity.txt");
    run(&[
        "export-age",
        "--key",
        a_priv.to_str().unwrap(),
        "-o",
        id_path.to_str().unwrap(),
    ]);
    let identity = fs::read_to_string(&id_path).unwrap();
    assert!(identity.contains("AGE-SECRET-KEY-PQ-1"));
    let recipient = age_recipient_from(&identity);
    assert!(recipient.starts_with("age1pq1"));

    // Exporting again without --force is refused.
    let again = Command::new(bin())
        .args([
            "export-age",
            "--key",
            a_priv.to_str().unwrap(),
            "-o",
            id_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!again.status.success());

    // `-o -` writes the same identity file to stdout.
    let stdout = run(&["export-age", "--key", a_priv.to_str().unwrap(), "-o", "-"]);
    assert_eq!(String::from_utf8(stdout.stdout).unwrap(), identity);

    // keygen and fingerprint both report the age recipient for X-Wing keys.
    let fp = run(&["fingerprint", a.join("pubkey.pem").to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&fp.stdout).contains(&recipient));
    let fp = run(&["fingerprint", &recipient]);
    assert!(String::from_utf8_lossy(&fp.stdout).contains(&recipient));

    // Import the identity elsewhere: it is the identical key.
    run(&[
        "import-key",
        "--from",
        id_path.to_str().unwrap(),
        "--out",
        b.to_str().unwrap(),
    ]);
    assert_eq!(
        fs::read_to_string(b.join("pubkey.pem")).unwrap(),
        fs::read_to_string(a.join("pubkey.pem")).unwrap()
    );

    // Encrypt straight to the age1pq1 recipient string; decrypt with the
    // imported key.
    let input = dir.join("msg.txt");
    fs::write(&input, b"age interop").unwrap();
    run(&["encrypt", "-r", &recipient, input.to_str().unwrap()]);
    let out = dir.join("out.txt");
    run(&[
        "decrypt",
        "-k",
        b.join("privkey.pem").to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        dir.join("msg.txt.pqf").to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&out).unwrap(), b"age interop");
}

#[test]
fn export_age_refuses_non_xwing_keys() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    run(&["keygen", "--out", dir.to_str().unwrap()]);
    let out = Command::new(bin())
        .args([
            "export-age",
            "--key",
            dir.join("privkey.pem").to_str().unwrap(),
            "-o",
            dir.join("id.txt").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("X-Wing"));
    assert!(!dir.join("id.txt").exists());
}

#[test]
fn import_refuses_classic_age_identity() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let id = dir.join("classic.txt");
    fs::write(
        &id,
        "# created: 2026-12-07\nAGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "import-key",
            "--from",
            id.to_str().unwrap(),
            "--out",
            dir.join("k").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    // Not routed to the SSH importer: the error is about age.
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not post-quantum"), "{err}");
}

#[test]
fn decrypt_points_age_files_to_the_right_command() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    run(&["keygen", "--xwing", "--out", dir.to_str().unwrap()]);
    let file = dir.join("msg.age");
    fs::write(&file, "age-encryption.org/v1\n-> mlkem768x25519 AAAA\n").unwrap();
    let out = Command::new(bin())
        .args([
            "decrypt",
            "-k",
            dir.join("privkey.pem").to_str().unwrap(),
            "-o",
            dir.join("out").to_str().unwrap(),
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("this is an age file"), "{err}");
}

#[cfg(feature = "age-files")]
#[test]
fn age_encrypt_and_decrypt_files() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let k = dir.join("k");
    fs::create_dir_all(&k).unwrap();
    run(&["keygen", "--xwing", "--out", k.to_str().unwrap()]);
    let pubkey = k.join("pubkey.pem");
    let privkey = k.join("privkey.pem");

    let input = dir.join("notes.txt");
    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&input, &payload).unwrap();

    // Binary, to a pubkey.pem; output defaults to notes.txt.age.
    run(&[
        "age",
        "encrypt",
        "-r",
        pubkey.to_str().unwrap(),
        input.to_str().unwrap(),
    ]);
    let age_file = dir.join("notes.txt.age");
    assert!(fs::read(&age_file)
        .unwrap()
        .starts_with(b"age-encryption.org/v1\n"));
    let out = dir.join("plain.txt");
    run(&[
        "age",
        "decrypt",
        "-k",
        privkey.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        age_file.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&out).unwrap(), payload);

    // Armored, to the age1pq1 recipient string; output defaults to stripping .age.
    let fp = run(&["fingerprint", pubkey.to_str().unwrap()]);
    let recipient = String::from_utf8_lossy(&fp.stdout)
        .lines()
        .find_map(|l| {
            l.strip_prefix("age recipient:")
                .map(|r| r.trim().to_owned())
        })
        .unwrap();
    let armored = dir.join("armored.txt.age");
    run(&[
        "age",
        "encrypt",
        "-a",
        "-r",
        &recipient,
        "-o",
        armored.to_str().unwrap(),
        input.to_str().unwrap(),
    ]);
    assert!(fs::read_to_string(&armored)
        .unwrap()
        .starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    run(&[
        "age",
        "decrypt",
        "-k",
        privkey.to_str().unwrap(),
        armored.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(dir.join("armored.txt")).unwrap(), payload);

    // A tampered file fails and leaves no output behind.
    let mut bad = fs::read(&age_file).unwrap();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let bad_path = dir.join("bad.age");
    fs::write(&bad_path, &bad).unwrap();
    let res = Command::new(bin())
        .args([
            "age",
            "decrypt",
            "-k",
            privkey.to_str().unwrap(),
            bad_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert!(!dir.join("bad").exists());

    // Non-X-Wing recipients are refused.
    let m = dir.join("m");
    fs::create_dir_all(&m).unwrap();
    run(&["keygen", "--out", m.to_str().unwrap()]);
    let res = Command::new(bin())
        .args([
            "age",
            "encrypt",
            "-r",
            m.join("pubkey.pem").to_str().unwrap(),
            "-o",
            dir.join("x.age").to_str().unwrap(),
            input.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert!(!dir.join("x.age").exists());
}
