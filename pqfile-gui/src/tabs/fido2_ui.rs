//! FIDO2 UI glue for the shared second-factor card (native, `fido2` feature only).
//!
//! CTAP2 device I/O itself lives in `crate::fido2`; this module only draws
//! widgets and manages the background job for the one action that touches
//! hardware directly here (enrollment - secret *derivation* happens inside
//! each tab's own encrypt/decrypt worker thread, once per batch).

use crate::colors::{c_card, c_red, c_subtext, c_surface1, c_text};
use crate::tabs::second_factor::{hint, SecondFactorState};
use crate::types::{Fido2Pending, FileInput, OpStatus};
use crate::widgets::card;
use eframe::egui::{self, RichText};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, Zeroizing};

/// State for the "Enroll New Token" widget, one enrollment flow shared by
/// both the Encrypt and Decrypt tabs.
#[derive(Default)]
pub(crate) struct Fido2EnrollState {
    pub(crate) pin: Zeroizing<String>,
    pub(crate) use_pin: bool,
    pub(crate) status: OpStatus,
    pub(crate) pending: Option<Fido2Pending<()>>,
}

impl Fido2EnrollState {
    /// Polled once per frame from the main update loop: drains the enroll
    /// job's result (if any) into `status`.
    pub(crate) fn poll(&mut self) {
        let Some(result) = self.pending.as_ref().and_then(|p| p.lock().unwrap().take()) else {
            return;
        };
        self.status = match result {
            Ok(()) => OpStatus::Ok(
                "Enrollment created. Touch the token again whenever you use it.".to_owned(),
            ),
            Err(e) => OpStatus::Err(e),
        };
        self.pending = None;
    }

    /// "Enroll New Token…" button and status line.
    fn show(&mut self, ui: &mut egui::Ui, dark: bool) {
        let running = self.pending.is_some();
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.use_pin, "Token requires a PIN");
            if self.use_pin {
                ui.add(
                    egui::TextEdit::singleline(&mut *self.pin)
                        .password(true)
                        .hint_text("PIN")
                        .desired_width(100.0),
                );
            }
        });
        ui.add_space(4.0);
        if ui
            .add_enabled(
                !running,
                egui::Button::new(
                    RichText::new("🔑  Enroll New Token…")
                        .size(13.0)
                        .color(c_text(dark)),
                ),
            )
            .on_hover_text(
                "Creates a new CTAP2 credential on the attached security key and saves an \
                 enrollment file. Touch the token when it lights up.",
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
                    RichText::new("Waiting for touch…")
                        .size(12.0)
                        .color(c_subtext(dark)),
                );
            });
        }
        crate::widgets::show_status(ui, &self.status, dark);
    }

    fn start(&mut self, ctx: &egui::Context) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Save FIDO2 enrollment file")
            .set_file_name("fido2-enrollment.txt")
            .save_file()
        else {
            return;
        };
        let pin: Option<Zeroizing<String>> =
            (self.use_pin && !self.pin.is_empty()).then(|| Zeroizing::new((*self.pin).clone()));
        // The PIN now lives only in the worker's copy.
        self.pin.zeroize();
        let pending: Fido2Pending<()> = Arc::new(Mutex::new(None));
        self.pending = Some(Arc::clone(&pending));
        self.status = OpStatus::None;
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = crate::fido2::enroll(&path, pin.as_deref().map(String::as_str))
                .map_err(|e| e.to_string());
            *pending.lock().unwrap() = Some(result);
            ctx.request_repaint();
        });
    }
}

/// The FIDO2 branch of the second-factor card: enrollment file, PIN (when
/// the enrollment needs one), and the enroll widget.
pub(crate) fn show_fido2_factor(
    ui: &mut egui::Ui,
    dark: bool,
    factor: &mut SecondFactorState,
    enroll: &mut Fido2EnrollState,
    encrypting: bool,
) {
    crate::widgets::file_row(
        ui,
        "Enrollment file",
        &mut factor.fido2_enrollment,
        "Enrollment",
        &[],
        dark,
    );
    show_pin_field_if_needed(ui, dark, &factor.fido2_enrollment, &mut factor.fido2_pin);
    ui.add_space(6.0);
    enroll.show(ui, dark);
    if encrypting {
        hint(
            ui,
            dark,
            "Decryption will require touching this same physical token in addition to \
             the passphrase.",
        );
    }
}

/// Peeks the loaded enrollment file's `pin_required` flag (no hardware touch)
/// and shows a PIN entry field only when it's set.
fn show_pin_field_if_needed(
    ui: &mut egui::Ui,
    dark: bool,
    enrollment: &FileInput,
    pin: &mut Zeroizing<String>,
) {
    let Some(path) = enrollment.path.as_deref() else {
        return;
    };
    match crate::fido2::enrollment_requires_pin(path) {
        Some(true) => {
            ui.add_space(4.0);
            card(ui, c_card(dark), c_surface1(dark), |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PIN:").size(13.0).color(c_subtext(dark)));
                    ui.add(
                        egui::TextEdit::singleline(&mut **pin)
                            .password(true)
                            .hint_text("Enter FIDO2 PIN…")
                            .desired_width(ui.available_width()),
                    );
                });
            });
        }
        Some(false) => {}
        None => {
            ui.add_space(4.0);
            ui.label(
                RichText::new("Could not read this enrollment file.")
                    .size(11.5)
                    .color(c_red(dark)),
            );
        }
    }
}
