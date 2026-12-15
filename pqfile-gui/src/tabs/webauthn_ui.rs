//! WebAuthn PRF UI glue for the shared second-factor card (wasm32 with the
//! off-by-default `webauthn-prf` feature only).
//!
//! The browser-native equivalent of `tabs::fido2_ui` - the actual
//! `navigator.credentials` calls live in `crate::webauthn`; this module only
//! draws widgets and manages the pending state for the one action that needs
//! an async browser round trip here: registering a new passkey (secret
//! *derivation* for an encrypt/decrypt batch happens in each tab's own
//! `poll_encrypt_webauthn`/`poll_decrypt_webauthn`, once per batch).

use crate::colors::{c_subtext, c_text};
use crate::tabs::second_factor::{hint, SecondFactorState};
use crate::types::{OpStatus, WebAuthnPending};
use eframe::egui::{self, RichText};

/// State for the "Register Passkey" widget, one registration flow shared by
/// both the Encrypt and Decrypt tabs.
#[derive(Default)]
pub(crate) struct WebAuthnEnrollState {
    pub(crate) status: OpStatus,
    pub(crate) pending: Option<WebAuthnPending<crate::webauthn::Enrollment>>,
}

impl WebAuthnEnrollState {
    /// Polled once per frame from the main update loop: drains the
    /// registration job's result (if any) into `status`, saving the resulting
    /// enrollment file (a browser download - there is no filesystem path to
    /// write to on wasm) on success.
    pub(crate) fn poll(&mut self) {
        let Some(result) = self.pending.as_ref().and_then(|p| p.lock().unwrap().take()) else {
            return;
        };
        self.pending = None;
        self.status = match result {
            Ok(enrollment) => {
                let bytes = enrollment.serialize().into_bytes();
                match crate::widgets::save_result("webauthn-enrollment.txt", &bytes, None, false) {
                    OpStatus::Ok(_) => OpStatus::Ok(
                        "Passkey registered. Enrollment file downloaded - keep it, you'll load \
                         it back in whenever you encrypt or decrypt with this passkey."
                            .to_owned(),
                    ),
                    other => other,
                }
            }
            Err(e) => OpStatus::Err(e),
        };
    }

    /// "Register Passkey…" button and status line.
    fn show(&mut self, ui: &mut egui::Ui, dark: bool) {
        let running = self.pending.is_some();
        if ui
            .add_enabled(
                !running,
                egui::Button::new(
                    RichText::new("🔑  Register Passkey…")
                        .size(13.0)
                        .color(c_text(dark)),
                ),
            )
            .on_hover_text(
                "Creates a new passkey (Windows Hello, iCloud Keychain, or a security key) \
                 requesting the WebAuthn PRF extension, and downloads an enrollment file.",
            )
            .clicked()
        {
            self.start(ui.ctx());
        }
        if running {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(14.0));
                ui.label(
                    RichText::new("Waiting for passkey…")
                        .size(12.0)
                        .color(c_subtext(dark)),
                );
            });
        }
        crate::widgets::show_status(ui, &self.status, dark);
    }

    fn start(&mut self, ctx: &egui::Context) {
        let pending: WebAuthnPending<crate::webauthn::Enrollment> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        self.pending = Some(std::sync::Arc::clone(&pending));
        self.status = OpStatus::None;
        let ctx = ctx.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let result = crate::webauthn::register().await;
            *pending.lock().unwrap() = Some(result);
            ctx.request_repaint();
        });
    }
}

/// The passkey branch of the second-factor card: enrollment file and the
/// register widget.
pub(crate) fn show_webauthn_factor(
    ui: &mut egui::Ui,
    dark: bool,
    factor: &mut SecondFactorState,
    enroll: &mut WebAuthnEnrollState,
    encrypting: bool,
) {
    crate::widgets::file_row(
        ui,
        "Enrollment file",
        &mut factor.webauthn_enrollment,
        "Enrollment",
        &[],
        dark,
    );
    ui.add_space(6.0);
    enroll.show(ui, dark);
    if encrypting {
        hint(
            ui,
            dark,
            "Decryption will require presenting this same passkey in addition to the \
             passphrase.",
        );
    }
}
