//! Post-quantum-only policy for the GUI, matching the CLI's `--pq-only`
//! (`pqfile-cli/src/pq_policy.rs`): refuse operations whose security rests on
//! classical public-key cryptography alone.
//!
//! In the GUI that means the Sealed Sender tab (identity keygen, seal,
//! unseal; static-static X25519) and importing an SSH key on the Keygen tab
//! (the key is derived from a classical Ed25519 key). Importing an age
//! identity file stays allowed: `pqfile::age` accepts only post-quantum
//! X-Wing identities. The GUI has no time-lock support, the CLI's third
//! refused path.
//!
//! Enabled by the "Post-quantum only" setting, or on desktop by the
//! `PQFILE_PQC_REQUIRED` environment variable, which, as in the CLI, takes
//! precedence over the setting for the whole session.

use crate::app::PqfileApp;

/// Environment variable shared with the CLI.
pub(crate) const ENV_VAR: &str = "PQFILE_PQC_REQUIRED";

pub(crate) const SEALED_SENDER_REASON: &str =
    "sealed sender authenticates the sender with classical X25519 only";
// SSH import is desktop-only (it needs a file dialog).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const SSH_IMPORT_REASON: &str =
    "importing an SSH key derives the key from a classical Ed25519 key";

/// Interprets the environment variable. `None` when it is unset, so the
/// setting decides. An unrecognised value turns the policy on: the CLI
/// refuses to run with one, and failing closed is the safe reading of a
/// variable someone set on purpose.
#[cfg(any(test, not(target_arch = "wasm32")))]
pub(crate) fn parse_env(value: Option<&str>) -> Option<bool> {
    let raw = value?;
    Some(!matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    ))
}

/// Reads the environment once at startup (desktop only; the web build has
/// no environment).
pub(crate) fn env_override() -> Option<bool> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let value = std::env::var(ENV_VAR).ok();
        parse_env(value.as_deref())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

/// The message shown when the policy refuses an operation.
pub(crate) fn refusal(reason: &str) -> String {
    format!(
        "Refused by the post-quantum-only policy: {reason}. Turn off \"Post-quantum only\" \
         in Settings to allow it."
    )
}

impl PqfileApp {
    /// Whether the post-quantum-only policy is in force this session.
    pub(crate) fn pq_only_active(&self) -> bool {
        self.pq_only_env.unwrap_or(self.settings.pq_only)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_parsing_matches_the_cli_and_fails_closed() {
        assert_eq!(parse_env(None), None);
        for on in ["1", "true", "YES", " on "] {
            assert_eq!(parse_env(Some(on)), Some(true), "{on:?}");
        }
        for off in ["", "0", "false", "No", "OFF"] {
            assert_eq!(parse_env(Some(off)), Some(false), "{off:?}");
        }
        assert_eq!(parse_env(Some("maybe")), Some(true));
    }

    #[test]
    fn env_overrides_the_setting_in_both_directions() {
        let mut app = PqfileApp::default();
        app.settings.pq_only = false;
        app.pq_only_env = Some(true);
        assert!(app.pq_only_active());
        app.settings.pq_only = true;
        app.pq_only_env = Some(false);
        assert!(!app.pq_only_active());
        app.pq_only_env = None;
        assert!(app.pq_only_active());
    }

    #[test]
    fn sealed_sender_actions_are_refused_when_active() {
        let mut app = PqfileApp {
            pq_only_env: Some(true),
            ..Default::default()
        };
        app.do_identity_keygen();
        app.do_seal();
        app.do_unseal();
        for status in [
            &app.sealed.identity_status,
            &app.sealed.seal_status,
            &app.sealed.unseal_status,
        ] {
            match status {
                crate::types::OpStatus::Err(msg) => {
                    assert!(msg.contains("post-quantum-only"), "{msg}")
                }
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn sealed_sender_actions_are_not_refused_when_inactive() {
        let mut app = PqfileApp {
            pq_only_env: Some(false),
            ..Default::default()
        };
        app.do_seal();
        if let crate::types::OpStatus::Err(msg) = &app.sealed.seal_status {
            assert!(!msg.contains("post-quantum-only"), "{msg}");
        }
    }
}
