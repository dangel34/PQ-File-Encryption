//! Second factors for the v10 passphrase-only format.
//!
//! A v10 file can require, besides the passphrase, one "something you have"
//! factor whose hashed value is mixed into the Argon2id derivation as its
//! secret (pepper) input. The header records which one (if any) the file
//! needs, so decrypting with the wrong kind, or with one the file does not
//! need, fails with a specific error before the KDF runs.
//!
//! [`SecondFactor`] names the factor for
//! [`crate::encrypt::encrypt_stream_passphrase_with_factor`] and
//! [`crate::decrypt::decrypt_stream_passphrase_with_factor`], which cover
//! every passphrase/keyfile/FIDO2/WebAuthn-PRF encrypt and decrypt variant.

/// The second factor presented alongside a passphrase for the v10
/// passphrase-only format.
///
/// The factors are mutually exclusive: a file is bound to at most one. New
/// kinds may be added in minor releases, hence `#[non_exhaustive]`.
///
/// The `Debug` output never includes the secret bytes.
#[non_exhaustive]
#[derive(Clone, Copy, Default)]
pub enum SecondFactor<'a> {
    /// Passphrase only.
    #[default]
    None,
    /// The raw content of a keyfile (any file the user chooses). Must be
    /// non-empty when encrypting.
    Keyfile(&'a [u8]),
    /// The 32-byte CTAP2 `hmac-secret` extension output of a FIDO2 token for
    /// a credential enrolled ahead of time. pqfile's core library does not
    /// talk to USB devices; obtaining this value is the caller's job.
    Fido2(&'a [u8; 32]),
    /// The 32-byte WebAuthn `prf` extension output
    /// (`getClientExtensionResults().prf.results.first`) for a credential
    /// enrolled ahead of time; the browser-native equivalent of
    /// [`SecondFactor::Fido2`].
    WebauthnPrf(&'a [u8; 32]),
}

impl SecondFactor<'_> {
    /// A short, stable name for this kind of factor: `"none"`, `"keyfile"`,
    /// `"fido2"` or `"webauthn-prf"`.
    pub fn kind(&self) -> &'static str {
        match self {
            SecondFactor::None => "none",
            SecondFactor::Keyfile(_) => "keyfile",
            SecondFactor::Fido2(_) => "fido2",
            SecondFactor::WebauthnPrf(_) => "webauthn-prf",
        }
    }
}

impl std::fmt::Debug for SecondFactor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecondFactor::None => f.write_str("SecondFactor::None"),
            other => write!(f, "SecondFactor({}, <redacted>)", other.kind()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secret_bytes() {
        let kf = [0xabu8; 4];
        let hs = [0xcdu8; 32];
        for f in [
            SecondFactor::Keyfile(&kf),
            SecondFactor::Fido2(&hs),
            SecondFactor::WebauthnPrf(&hs),
        ] {
            let d = format!("{f:?}");
            assert!(d.contains("<redacted>"), "{d}");
            assert!(!d.contains("171") && !d.contains("ab") && !d.contains("205"));
        }
        assert_eq!(
            format!("{:?}", SecondFactor::default()),
            "SecondFactor::None"
        );
    }
}
