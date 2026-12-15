//! The v10 passphrase-mode second factor (keyfile, FIDO2 token, or WebAuthn
//! passkey), shared by the Encrypt and Decrypt tabs: one state struct, one
//! validation path, and one selector card, parameterized only by which side
//! (encrypt or decrypt) is asking. Mirrors the CLI's `--keyfile` / `--fido2`
//! mutual exclusivity.

use crate::app::PqfileApp;
use crate::colors::{c_card, c_subtext, c_surface1};
use crate::types::{FileInput, SecondFactorMode};
use crate::widgets::{card, file_row, section_label};
use eframe::egui::{self, RichText};
use zeroize::Zeroizing;

/// Second-factor selection and inputs for one tab.
#[derive(Default)]
pub(crate) struct SecondFactorState {
    pub(crate) mode: SecondFactorMode,
    pub(crate) keyfile: FileInput,
    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
    pub(crate) fido2_enrollment: FileInput,
    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
    pub(crate) fido2_pin: Zeroizing<String>,
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn_enrollment: FileInput,
}

/// The validated second-factor inputs for one batch, before any hardware is
/// touched. FIDO2 carries the enrollment path and PIN rather than an
/// already-derived secret, since deriving it means touching hardware and must
/// happen on the worker thread, not the UI thread. WebAuthn carries the
/// parsed enrollment, resolved asynchronously by the tab itself (a browser
/// passkey prompt).
#[derive(Default)]
pub(crate) struct SecondFactorInputs {
    pub(crate) keyfile: Option<Zeroizing<Vec<u8>>>,
    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
    pub(crate) fido2: Option<(std::path::PathBuf, Option<Zeroizing<String>>)>,
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn: Option<crate::webauthn::Enrollment>,
}

/// Keyfile bytes and FIDO2 secret, ready to reuse across every file in a batch.
pub(crate) type ResolvedFactors = (Option<Zeroizing<Vec<u8>>>, Option<Zeroizing<[u8; 32]>>);

impl SecondFactorState {
    pub(crate) fn poll(&mut self) {
        self.keyfile.poll();
        #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
        self.fido2_enrollment.poll();
        #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
        self.webauthn_enrollment.poll();
    }

    /// Zeroizes the FIDO2 PIN field, once a batch has taken its own copy.
    pub(crate) fn zeroize_pin(&mut self) {
        #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
        zeroize::Zeroize::zeroize(&mut *self.fido2_pin);
    }

    /// Wipes every secret-bearing input (the keyfile bytes and FIDO2 PIN).
    pub(crate) fn wipe_secrets(&mut self) {
        self.keyfile.clear();
        self.zeroize_pin();
    }

    /// Validates the selected factor's inputs. `encrypting` only picks the
    /// wording of the error messages.
    pub(crate) fn inputs(&self, encrypting: bool) -> Result<SecondFactorInputs, String> {
        #[cfg_attr(
            not(any(
                all(not(target_arch = "wasm32"), feature = "fido2"),
                all(target_arch = "wasm32", feature = "webauthn-prf")
            )),
            allow(unused_variables)
        )]
        let article = if encrypting { "a" } else { "the" };
        let mut out = SecondFactorInputs::default();
        match self.mode {
            SecondFactorMode::None => {}
            SecondFactorMode::Keyfile => {
                let Some(data) = self.keyfile.data.clone() else {
                    return Err(if encrypting {
                        "Choose a keyfile."
                    } else {
                        "Choose the keyfile used at encryption time."
                    }
                    .to_owned());
                };
                out.keyfile = Some(Zeroizing::new(data));
            }
            #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
            SecondFactorMode::Fido2 => {
                let Some(path) = self.fido2_enrollment.path.clone() else {
                    return Err(format!("Choose {article} FIDO2 enrollment file."));
                };
                let pin = (!self.fido2_pin.is_empty()).then(|| self.fido2_pin.clone());
                out.fido2 = Some((path, pin));
            }
            #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
            SecondFactorMode::WebAuthnPrf => {
                let Some(data) = self.webauthn_enrollment.data.as_deref() else {
                    return Err(format!("Choose {article} WebAuthn enrollment file."));
                };
                let text = std::str::from_utf8(data)
                    .map_err(|_| "Could not read the WebAuthn enrollment file.".to_owned())?;
                out.webauthn = Some(crate::webauthn::Enrollment::parse(text)?);
            }
        }
        Ok(out)
    }
}

impl SecondFactorInputs {
    /// Derives the FIDO2 secret (a blocking hardware touch) at most once for
    /// the whole batch. Never called with a WebAuthn enrollment present: that
    /// is an async browser call, intercepted by the tab before this runs.
    pub(crate) fn resolve(self) -> Result<ResolvedFactors, String> {
        #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
        debug_assert!(
            self.webauthn.is_none(),
            "webauthn second factor must be resolved asynchronously before resolve()"
        );
        #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
        let fido2_secret = match self.fido2 {
            None => None,
            Some((path, pin)) => Some(
                crate::fido2::derive_secret(&path, pin.as_deref().map(String::as_str))
                    .map_err(|e| e.to_string())?,
            ),
        };
        #[cfg(not(all(not(target_arch = "wasm32"), feature = "fido2")))]
        let fido2_secret = None;
        Ok((self.keyfile, fido2_secret))
    }
}

impl PqfileApp {
    /// The "SECOND FACTOR" selector card for the Encrypt (`encrypting`) or
    /// Decrypt tab's passphrase mode.
    pub(crate) fn show_second_factor_card(
        &mut self,
        ui: &mut egui::Ui,
        dark: bool,
        job_running: bool,
        encrypting: bool,
    ) {
        let factor = if encrypting {
            &mut self.encrypt.factor
        } else {
            &mut self.decrypt.factor
        };
        #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
        let fido2_enroll = &mut self.fido2_enroll;
        #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
        let webauthn_enroll = &mut self.webauthn_enroll;

        section_label(
            ui,
            if encrypting {
                "SECOND FACTOR (OPTIONAL)"
            } else {
                "SECOND FACTOR (IF ANY)"
            },
            dark,
        );
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.add_enabled_ui(!job_running, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut factor.mode, SecondFactorMode::None, "None");
                    ui.selectable_value(&mut factor.mode, SecondFactorMode::Keyfile, "Keyfile");
                    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
                    ui.selectable_value(&mut factor.mode, SecondFactorMode::Fido2, "FIDO2 token");
                    // Off by default (`webauthn-prf` feature): real-world
                    // browser/OS support for the WebAuthn PRF extension is
                    // still too inconsistent to be usable (verified
                    // firsthand - Windows Hello via Edge registers but
                    // doesn't return a PRF output, Firefox fails
                    // registration outright, Bitwarden's passkey provider
                    // doesn't implement PRF at all). The implementation
                    // itself is complete and spec-correct; ship the feature
                    // by default once the ecosystem catches up.
                    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
                    ui.selectable_value(
                        &mut factor.mode,
                        SecondFactorMode::WebAuthnPrf,
                        "Passkey (experimental)",
                    );
                });
                match factor.mode {
                    SecondFactorMode::None => {}
                    SecondFactorMode::Keyfile => {
                        ui.add_space(6.0);
                        let label = if encrypting {
                            "Keyfile (any non-empty file)"
                        } else {
                            "Keyfile (same file used at encryption time)"
                        };
                        file_row(ui, label, &mut factor.keyfile, "", &[], dark);
                        if encrypting {
                            hint(
                                ui,
                                dark,
                                "Decryption will require this exact file's bytes in addition \
                                 to the passphrase.",
                            );
                        }
                    }
                    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
                    SecondFactorMode::Fido2 => {
                        crate::tabs::fido2_ui::show_fido2_factor(
                            ui,
                            dark,
                            factor,
                            fido2_enroll,
                            encrypting,
                        );
                    }
                    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
                    SecondFactorMode::WebAuthnPrf => {
                        crate::tabs::webauthn_ui::show_webauthn_factor(
                            ui,
                            dark,
                            factor,
                            webauthn_enroll,
                            encrypting,
                        );
                    }
                }
            });
        });
    }
}

/// Small explanatory line under a second-factor input.
pub(crate) fn hint(ui: &mut egui::Ui, dark: bool, text: &str) {
    ui.label(RichText::new(text).size(11.5).color(c_subtext(dark)));
}
