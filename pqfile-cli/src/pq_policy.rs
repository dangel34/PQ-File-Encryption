//! `--pq-only` policy: refuse operations whose security rests on classical
//! (quantum-vulnerable) public-key cryptography alone.
//!
//! Enabled by any of, highest precedence first:
//! 1. the global `--pq-only` flag;
//! 2. the `PQFILE_PQC_REQUIRED` environment variable (`1`/`true`/`yes`/`on`
//!    enables it; `0`/`false`/`no`/`off` or an empty value disables it, which
//!    also overrides the config file for one invocation);
//! 3. `pq_only = true` in the config file (ignored under `--no-config`).
//!
//! What it refuses, and why:
//! - `identity-keygen`, `seal`, `unseal`: sealed sender authenticates the
//!   sender with a static-static X25519 exchange only.
//! - `import-key` from an SSH key: the derived ML-KEM key's secret comes
//!   from a classical Ed25519 SSH key, so it is only as strong as that key.
//!   Importing an age identity file is allowed: `pqfile::age` accepts only
//!   post-quantum (`AGE-SECRET-KEY-PQ-1…`, X-Wing) identities and refuses
//!   classic X25519 ones itself.
//! - `encrypt --tlock-round`, `decrypt --tlock`, `check --tlock`: drand
//!   time-lock encryption is pairing-based (BLS12-381).
//!
//! What it allows: ML-KEM and hybrid X25519+ML-KEM keys (a hybrid stays secure
//! while ML-KEM holds), ML-DSA and SLH-DSA signatures and certificates, and
//! passphrase, keyfile and FIDO2 modes, which are symmetric.
//!
//! Like age's `AGE_PQC_REQUIRED`, this is an opt-in guard against using a
//! classical-only path by accident, not a change to any file format.
//!
//! Interactive mode (`pqfile` with no arguments, `interactive.rs`) does not
//! go through [`check`]: it builds no `Command`. It needs no check today
//! because its encrypt, decrypt and keygen flows only reach allowed paths
//! (key or passphrase encryption, ML-KEM/hybrid/X-Wing keygen, no time-lock).
//! A new interactive flow that can reach sealed sender, SSH import or
//! time-lock must call [`is_enabled`] and refuse the same way. The GUI has
//! its own copy of this policy (`pqfile-gui/src/pq_policy.rs`).

use std::io;

use pqfile::error::PqfileError;

use crate::Command;

/// Environment variable that turns the policy on or off.
pub(crate) const ENV_VAR: &str = "PQFILE_PQC_REQUIRED";

/// Interprets the environment variable. `None` when it is unset, so the
/// config file decides; an unrecognised value is an error rather than a
/// silent "off".
fn env_setting(value: Option<&str>) -> Result<Option<bool>, PqfileError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "" | "0" | "false" | "no" | "off" => Ok(Some(false)),
        other => Err(PqfileError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{ENV_VAR} must be 1/true/yes/on or 0/false/no/off, got `{other}`"),
        ))),
    }
}

/// Resolves the effective setting from the flag, the environment and the
/// config file, in that order of precedence. `config_value` is only called
/// when neither the flag nor the environment decides, so the config file is
/// read only when it matters.
pub(crate) fn is_enabled(
    flag: bool,
    env_value: Option<&str>,
    config_value: impl FnOnce() -> Result<bool, PqfileError>,
) -> Result<bool, PqfileError> {
    if flag {
        return Ok(true);
    }
    match env_setting(env_value)? {
        Some(v) => Ok(v),
        None => config_value(),
    }
}

/// Checks `command` against the policy for this invocation. The environment
/// and config file are consulted only for a command the policy could refuse,
/// so for every other command a malformed config file or environment value
/// changes nothing.
pub(crate) fn check(flag: bool, no_config: bool, command: &Command) -> Result<(), PqfileError> {
    if classical_only_reason(command).is_none() {
        return Ok(());
    }
    let env = std::env::var_os(ENV_VAR);
    let env = match env.as_deref().map(|v| v.to_str()) {
        None => None,
        Some(Some(v)) => Some(v),
        Some(None) => {
            return Err(PqfileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{ENV_VAR} is not valid UTF-8"),
            )))
        }
    };
    let enabled = is_enabled(flag, env, || {
        crate::config::load_config(no_config).map(|c| c.pq_only)
    })?;
    enforce(enabled, command)
}

/// Whether `path` holds an age identity file. `import-key` routes those to
/// `pqfile::age::import_identity`, which accepts only post-quantum identities.
/// Anything unreadable counts as "no", so the policy stays closed. The file is
/// read again by `import-key` itself; swapping it in between could only
/// defeat the guard of the user who owns it, which is not a boundary this
/// opt-in check claims to hold.
fn is_age_identity_file(path: &std::path::Path) -> bool {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut text = zeroize::Zeroizing::new(String::new());
    // Identity files are a few lines; the cap keeps a huge or endless file
    // (a pipe, /dev/zero) from being read whole.
    if file.take(64 * 1024).read_to_string(&mut text).is_err() {
        return false;
    }
    pqfile::age::is_age_identity(&text)
}

/// Why `command` relies on classical-only cryptography, or `None` if it
/// doesn't.
pub(crate) fn classical_only_reason(command: &Command) -> Option<&'static str> {
    match command {
        Command::IdentityKeygen { .. } | Command::Seal { .. } | Command::Unseal { .. } => {
            Some("sealed sender authenticates the sender with classical X25519 only")
        }
        Command::ImportKey { from, .. } => {
            if is_age_identity_file(from) {
                None
            } else {
                Some("import-key derives the key from a classical Ed25519 SSH key")
            }
        }
        #[cfg(feature = "tlock")]
        Command::Encrypt {
            tlock_round: Some(_),
            ..
        } => Some(TLOCK_REASON),
        #[cfg(feature = "tlock")]
        Command::Decrypt { unlock, .. } | Command::Check { unlock, .. } if unlock.tlock => {
            Some(TLOCK_REASON)
        }
        _ => None,
    }
}

#[cfg(feature = "tlock")]
const TLOCK_REASON: &str = "time-lock encryption is pairing-based (BLS12-381), not post-quantum";

/// Returns an error if the policy is on and `command` is classical-only.
pub(crate) fn enforce(enabled: bool, command: &Command) -> Result<(), PqfileError> {
    match classical_only_reason(command) {
        Some(reason) if enabled => Err(PqfileError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refused by the post-quantum-only policy: {reason}. If --pq-only was \
                 passed, drop it; otherwise {ENV_VAR}=0 turns off a policy set by the \
                 environment or the config file's pq_only key for this run"
            ),
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// Parses on a 16 MB-stack thread, as `main` does: clap's derived parser
    /// for this many subcommands overflows the default test-thread stack in
    /// unoptimised Windows builds (see `main`).
    fn command(args: &[&str]) -> Command {
        let mut argv: Vec<String> = vec!["pqfile".to_owned()];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || crate::Cli::try_parse_from(argv).unwrap().command)
            .expect("spawn parser thread")
            .join()
            .expect("parser thread panicked")
    }

    fn cfg(v: bool) -> impl FnOnce() -> Result<bool, PqfileError> {
        move || Ok(v)
    }

    #[test]
    fn precedence_flag_then_env_then_config() {
        assert!(is_enabled(true, Some("0"), cfg(false)).unwrap());
        assert!(is_enabled(false, Some("1"), cfg(false)).unwrap());
        assert!(!is_enabled(false, Some("0"), cfg(true)).unwrap());
        assert!(!is_enabled(false, Some(""), cfg(true)).unwrap());
        assert!(is_enabled(false, None, cfg(true)).unwrap());
        assert!(!is_enabled(false, None, cfg(false)).unwrap());
        assert!(is_enabled(false, Some(" TRUE "), cfg(false)).unwrap());
        assert!(is_enabled(false, Some("maybe"), cfg(false)).is_err());
    }

    #[test]
    fn config_is_not_read_when_flag_or_env_decides() {
        let unreachable = || -> Result<bool, PqfileError> { panic!("config read") };
        assert!(is_enabled(true, None, unreachable).unwrap());
        assert!(!is_enabled(false, Some("0"), unreachable).unwrap());
    }

    #[test]
    fn check_ignores_commands_the_policy_never_refuses() {
        // No env/config lookup happens for these, so this holds whatever the
        // test environment's PQFILE_PQC_REQUIRED or config file says.
        assert!(check(true, true, &command(&["keygen", "--out", "d"])).is_ok());
    }

    #[test]
    fn refuses_classical_only_commands() {
        for args in [
            &["identity-keygen", "--out", "d"][..],
            &[
                "seal",
                "-k",
                "id",
                "--recipient-identity",
                "rid",
                "-r",
                "pub",
                "in",
            ][..],
            &[
                "unseal",
                "-k",
                "priv",
                "--identity-key",
                "id",
                "-s",
                "sid",
                "in",
            ][..],
            &["import-key", "--from", "id_ed25519", "--out", "d"][..],
        ] {
            let cmd = command(args);
            assert!(classical_only_reason(&cmd).is_some(), "{args:?}");
            assert!(enforce(true, &cmd).is_err(), "{args:?}");
            assert!(enforce(false, &cmd).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn allows_importing_an_age_identity() {
        let dir = tempfile::TempDir::new().unwrap();
        let id = dir.path().join("identity.txt");
        std::fs::write(
            &id,
            "# public key: age1pq1...\nAGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR\n",
        )
        .unwrap();
        let cmd = command(&["import-key", "--from", id.to_str().unwrap(), "--out", "d"]);
        assert!(classical_only_reason(&cmd).is_none());
        assert!(enforce(true, &cmd).is_ok());

        let ssh = dir.path().join("id_ed25519");
        std::fs::write(&ssh, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        let cmd = command(&["import-key", "--from", ssh.to_str().unwrap(), "--out", "d"]);
        assert!(enforce(true, &cmd).is_err());
    }

    #[cfg(feature = "tlock")]
    #[test]
    fn refuses_tlock() {
        let cmd = command(&["encrypt", "--tlock-round", "1", "a"]);
        assert!(enforce(true, &cmd).is_err());
        let cmd = command(&["decrypt", "--tlock", "a"]);
        assert!(enforce(true, &cmd).is_err());
    }

    #[test]
    fn allows_post_quantum_commands() {
        for args in [
            &["keygen", "--out", "d"][..],
            &["keygen", "--out", "d", "--hybrid"][..],
            &["encrypt", "-r", "pub.pem", "a"][..],
            &["decrypt", "-k", "priv.pem", "a"][..],
            &["sign-keygen", "--out", "d"][..],
        ] {
            let cmd = command(args);
            assert!(classical_only_reason(&cmd).is_none(), "{args:?}");
            assert!(enforce(true, &cmd).is_ok(), "{args:?}");
        }
    }

    /// `migrate` decrypts classic age files, but only to re-encrypt them to
    /// X-Wing, which is what the policy wants.
    #[cfg(feature = "age-migrate")]
    #[test]
    fn allows_migrate() {
        let cmd = command(&[
            "migrate",
            "-i",
            "keys.txt",
            "-r",
            "pub.pem",
            "--no-verify",
            "a.age",
        ]);
        assert!(enforce(true, &cmd).is_ok());
    }
}
