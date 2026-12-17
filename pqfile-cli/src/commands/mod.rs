//! One module per CLI subcommand family. `main.rs` holds only argument
//! parsing (`Cli`/`Command`/`TlockCommand`) and dispatch; every subcommand's
//! actual logic lives here.

#[cfg(feature = "age-files")]
pub(crate) mod age;
pub(crate) mod archive;
#[cfg(feature = "audit")]
pub(crate) mod audit;
pub(crate) mod cert;
pub(crate) mod decrypt;
pub(crate) mod encrypt;
pub(crate) mod git_filter;
pub(crate) mod inspect;
pub(crate) mod keygen;
pub(crate) mod keys;
#[cfg(feature = "age-migrate")]
pub(crate) mod migrate;
pub(crate) mod sealed_sender;
pub(crate) mod shamir;
pub(crate) mod sign;
#[cfg(feature = "stego")]
pub(crate) mod stego;
