//! Integration tests for `pqfile git-filter` (clean/smudge/textconv), first
//! driven directly over stdin/stdout, then through a real git repository.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqfile")
}

/// Runs pqfile in `cwd` with `stdin` piped in. The config file is isolated
/// by pointing every config location at `cwd`.
fn run_in(cwd: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .current_dir(cwd)
        .env("APPDATA", cwd)
        .env("XDG_CONFIG_HOME", cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn keygen(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let out = dir.join(name);
    fs::create_dir_all(&out).unwrap();
    let status = Command::new(bin())
        .args(["--no-config", "keygen", "--out", out.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success(), "keygen failed");
    (out.join("pubkey.pem"), out.join("privkey.pem"))
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn clean_smudge_textconv_over_stdio() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let (alice_pub, alice_priv) = keygen(dir, "alice");
    let (bob_pub, bob_priv) = keygen(dir, "bob");
    let (_, mallory_priv) = keygen(dir, "mallory");
    fs::write(
        dir.join(".pqfile-recipients"),
        format!("# team\r\n{}\r\n{}  # bob\r\n", s(&alice_pub), s(&bob_pub)),
    )
    .unwrap();

    let secret = b"db_password=hunter2\n";
    let clean = run_in(dir, &["git-filter", "clean", "--", "secrets/a.txt"], secret);
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let ct = clean.stdout;
    assert!(ct.starts_with(b"PQFL"), "clean must output a .pqf file");

    // Already-encrypted input passes through unchanged (no double encryption).
    let again = run_in(dir, &["git-filter", "clean", "--", "secrets/a.txt"], &ct);
    assert!(again.status.success());
    assert_eq!(again.stdout, ct);

    // Both recipients decrypt.
    for key in [&alice_priv, &bob_priv] {
        let out = run_in(dir, &["git-filter", "smudge", "-k", s(key), "--", "a"], &ct);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, secret);
    }

    // A key the file is not encrypted to, and no key at all, leave the
    // ciphertext in place and succeed, with a warning.
    let out = run_in(
        dir,
        &["git-filter", "smudge", "-k", s(&mallory_priv), "--", "a"],
        &ct,
    );
    assert!(out.status.success());
    assert_eq!(out.stdout, ct);
    assert!(String::from_utf8_lossy(&out.stderr).contains("leaving a encrypted"));
    let out = run_in(dir, &["git-filter", "smudge", "--", "a"], &ct);
    assert!(out.status.success());
    assert_eq!(out.stdout, ct);

    // A damaged file is never decrypted to wrong plaintext.
    let mut damaged = ct.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let out = run_in(
        dir,
        &["git-filter", "smudge", "-k", s(&alice_priv), "--", "a"],
        &damaged,
    );
    assert!(out.status.success());
    assert_eq!(out.stdout, damaged);

    // Plaintext committed before the filter existed passes through.
    let out = run_in(
        dir,
        &["git-filter", "smudge", "-k", s(&alice_priv), "--", "a"],
        b"plain",
    );
    assert_eq!(out.stdout, b"plain");

    // A missing key file is a configuration error, not a silent pass-through.
    let out = run_in(
        dir,
        &["git-filter", "smudge", "-k", "no-such.pem", "--", "a"],
        &ct,
    );
    assert!(!out.status.success());

    // textconv shows plaintext, or a placeholder line without a usable key.
    let ct_file = dir.join("a.pqf");
    fs::write(&ct_file, &ct).unwrap();
    let out = run_in(
        dir,
        &["git-filter", "textconv", "-k", s(&bob_priv), s(&ct_file)],
        b"",
    );
    assert_eq!(out.stdout, secret);
    let out = run_in(
        dir,
        &[
            "git-filter",
            "textconv",
            "-k",
            s(&mallory_priv),
            s(&ct_file),
        ],
        b"",
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("<pqfile: encrypted"));

    // -r overrides the recipients file.
    let out = run_in(
        dir,
        &["git-filter", "clean", "-r", s(&bob_pub), "--", "a"],
        secret,
    );
    let only_bob = out.stdout;
    let out = run_in(
        dir,
        &["git-filter", "smudge", "-k", s(&alice_priv), "--", "a"],
        &only_bob,
    );
    assert_eq!(out.stdout, only_bob, "alice is not a recipient with -r bob");
    let out = run_in(
        dir,
        &["git-filter", "smudge", "-k", s(&bob_priv), "--", "a"],
        &only_bob,
    );
    assert_eq!(out.stdout, secret);

    // No recipients anywhere is an error.
    let empty = dir.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let out = run_in(&empty, &["git-filter", "clean", "--", "a"], secret);
    assert!(!out.status.success());
}

fn git(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"])
        .args(args)
        .current_dir(cwd)
        .env("APPDATA", home)
        .env("XDG_CONFIG_HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn status(cwd: &Path, home: &Path) -> String {
    String::from_utf8(git(cwd, home, &["status", "--porcelain"]).stdout).unwrap()
}

#[test]
fn git_repository_roundtrip_and_stable_status() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("git not installed; skipping");
        return;
    }
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let (alice_pub, alice_priv) = keygen(dir, "alice");
    let (bob_pub, bob_priv) = keygen(dir, "bob");
    let program = bin().replace('\\', "/");

    let repo = dir.join("repo");
    fs::create_dir_all(repo.join("secrets")).unwrap();
    git(&repo, dir, &["init", "-q"]);
    fs::write(
        repo.join(".pqfile-recipients"),
        format!("{}\n{}\n", s(&alice_pub), s(&bob_pub)),
    )
    .unwrap();
    fs::write(
        repo.join(".gitattributes"),
        "secrets/** filter=pqfile diff=pqfile\n",
    )
    .unwrap();
    let out = run_in(
        &repo,
        &[
            "git-filter",
            "install",
            "-k",
            s(&alice_priv),
            "--program",
            &program,
        ],
        b"",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let secret = "api_key=abc123\n";
    fs::write(repo.join("secrets/a.txt"), secret).unwrap();
    git(&repo, dir, &["add", "."]);
    git(&repo, dir, &["commit", "-q", "-m", "init"]);

    let blob = git(&repo, dir, &["cat-file", "-p", "HEAD:secrets/a.txt"]).stdout;
    assert!(
        blob.starts_with(b"PQFL"),
        "the committed blob must be encrypted"
    );
    assert_eq!(
        fs::read_to_string(repo.join("secrets/a.txt")).unwrap(),
        secret
    );

    // Re-running clean on an unchanged file (forced here by a full index
    // refresh) must reproduce the committed blob, so status stays clean.
    git(&repo, dir, &["rm", "-q", "--cached", "secrets/a.txt"]);
    git(&repo, dir, &["add", "secrets/a.txt"]);
    assert_eq!(
        status(&repo, dir),
        "",
        "unchanged file must not show as modified"
    );

    // git diff shows plaintext through textconv.
    fs::write(repo.join("secrets/a.txt"), "api_key=changed\n").unwrap();
    let diff = String::from_utf8(git(&repo, dir, &["diff"]).stdout).unwrap();
    assert!(
        diff.contains("-api_key=abc123") && diff.contains("+api_key=changed"),
        "{diff}"
    );
    git(&repo, dir, &["checkout", "--", "secrets/a.txt"]);

    // A clone with bob's key checks out plaintext and stays clean after a
    // forced re-clean, thanks to the cache smudge filled.
    let clone = dir.join("clone");
    git(
        dir,
        dir,
        &["clone", "-q", "--no-checkout", s(&repo), s(&clone)],
    );
    let out = run_in(
        &clone,
        &[
            "git-filter",
            "install",
            "-k",
            s(&bob_priv),
            "--program",
            &program,
        ],
        b"",
    );
    assert!(out.status.success());
    git(&clone, dir, &["checkout", "-q", "main"]);
    assert_eq!(
        fs::read_to_string(clone.join("secrets/a.txt")).unwrap(),
        secret
    );
    git(&clone, dir, &["rm", "-q", "--cached", "secrets/a.txt"]);
    git(&clone, dir, &["add", "secrets/a.txt"]);
    assert_eq!(status(&clone, dir), "");

    // clear-cache, then a recipient change, re-encrypts on renormalize.
    let out = run_in(&repo, &["git-filter", "clear-cache"], b"");
    assert!(out.status.success());
    fs::write(
        repo.join(".pqfile-recipients"),
        format!("{}\n", s(&alice_pub)),
    )
    .unwrap();
    git(&repo, dir, &["add", "--renormalize", "."]);
    let st = status(&repo, dir);
    assert!(
        st.contains("secrets/a.txt"),
        "renormalize must re-encrypt: {st}"
    );
}
