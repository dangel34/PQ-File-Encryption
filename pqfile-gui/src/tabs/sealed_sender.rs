use crate::app::PqfileApp;
#[cfg(not(target_arch = "wasm32"))]
use crate::colors::c_text;
use crate::colors::{c_accent, c_card, c_chrome, c_subtext, c_surface1, c_yellow};
use crate::types::{OpStatus, SealedSenderSubTab, Tab};
use crate::widgets::{
    card, file_row, passphrase_row, save_result, section_label, seg_tabs, show_status,
    tab_heading_help,
};
use eframe::egui::{self, RichText, Vec2};
use pqfile::sealed_sender;
use zeroize::Zeroize;

/// Sealed Sender tab state: identity keygen, Seal, and Unseal.
#[derive(Default)]
pub(crate) struct SealedSenderState {
    pub(crate) sub_tab: SealedSenderSubTab,
    pub(crate) identity_use_passphrase: bool,
    pub(crate) identity_passphrase: zeroize::Zeroizing<String>,
    pub(crate) identity_passphrase_confirm: zeroize::Zeroizing<String>,
    pub(crate) identity_status: crate::types::OpStatus,
    pub(crate) seal_sender_identity_key: crate::types::FileInput,
    pub(crate) seal_sender_identity_passphrase: zeroize::Zeroizing<String>,
    pub(crate) seal_sender_identity_passphrase_visible: bool,
    pub(crate) seal_recipient_identity_pubkey: crate::types::FileInput,
    pub(crate) seal_recipient_pubkey: crate::types::FileInput,
    pub(crate) seal_input: crate::types::FileInput,
    pub(crate) seal_status: crate::types::OpStatus,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) seal_output_path: Option<String>,
    pub(crate) unseal_privkey: crate::types::FileInput,
    pub(crate) unseal_privkey_passphrase: zeroize::Zeroizing<String>,
    pub(crate) unseal_privkey_passphrase_visible: bool,
    pub(crate) unseal_identity_key: crate::types::FileInput,
    pub(crate) unseal_identity_passphrase: zeroize::Zeroizing<String>,
    pub(crate) unseal_identity_passphrase_visible: bool,
    pub(crate) unseal_sender_identity_pubkey: crate::types::FileInput,
    pub(crate) unseal_input: crate::types::FileInput,
    pub(crate) unseal_status: crate::types::OpStatus,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) unseal_output_path: Option<String>,
}

impl PqfileApp {
    pub(crate) fn show_sealed_sender(&mut self, ui: &mut egui::Ui, dark: bool) {
        if tab_heading_help(ui, "Sealed Sender", dark) {
            self.help_modal_open = Some(Tab::SealedSender);
        }
        ui.label(
            RichText::new(
                "Prove your identity to a specific recipient without leaving behind proof a \
                 third party could ever check. Uses a separate X25519 identity key pair from \
                 your encryption and signing keys.",
            )
            .size(13.0)
            .color(c_subtext(dark)),
        );
        ui.add_space(10.0);

        if self.pq_only_active() {
            ui.label(
                RichText::new(format!(
                    "⚠  The post-quantum-only policy is on, so sealed sender is disabled: {}.",
                    crate::pq_policy::SEALED_SENDER_REASON
                ))
                .size(12.5)
                .color(c_yellow(dark)),
            );
            ui.add_space(8.0);
        }

        seg_tabs(
            ui,
            &mut self.sealed.sub_tab,
            &[
                ("Identity Keys", SealedSenderSubTab::Identity),
                ("Seal", SealedSenderSubTab::Seal),
                ("Unseal", SealedSenderSubTab::Unseal),
            ],
            dark,
        );

        match self.sealed.sub_tab {
            SealedSenderSubTab::Identity => self.show_identity_keygen_section(ui, dark),
            SealedSenderSubTab::Seal => self.show_seal_section(ui, dark),
            SealedSenderSubTab::Unseal => self.show_unseal_section(ui, dark),
        }
    }

    // ── Identity keygen ───────────────────────────────────────────────────

    fn show_identity_keygen_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        section_label(ui, "GENERATE IDENTITY KEY PAIR", dark);

        #[cfg(not(target_arch = "wasm32"))]
        {
            let dir_display = if self.settings.output_dir.is_empty() {
                "Not set (configure in Settings)".to_owned()
            } else {
                self.settings.output_dir.clone()
            };
            card(ui, c_card(dark), c_surface1(dark), |ui| {
                ui.label(RichText::new(dir_display).size(13.0).color(
                    if self.settings.output_dir.is_empty() {
                        crate::colors::c_overlay(dark)
                    } else {
                        c_text(dark)
                    },
                ));
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Writes identity_pubkey.pem and identity_privkey.pem. \
                         Change the directory in Settings > Default Output Directory.",
                    )
                    .size(11.5)
                    .color(crate::colors::c_overlay(dark)),
                );
            });
            ui.add_space(10.0);
        }
        #[cfg(target_arch = "wasm32")]
        {
            card(ui, c_card(dark), c_surface1(dark), |ui| {
                ui.label(
                    RichText::new(
                        "identity_pubkey.pem and identity_privkey.pem will be downloaded to \
                         your downloads folder.",
                    )
                    .size(13.0)
                    .color(c_subtext(dark)),
                );
            });
            ui.add_space(10.0);
        }

        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.checkbox(
                &mut self.sealed.identity_use_passphrase,
                RichText::new("Protect the identity private key with a passphrase")
                    .size(13.0)
                    .color(c_subtext(dark)),
            );
            if self.sealed.identity_use_passphrase {
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::singleline(&mut *self.sealed.identity_passphrase)
                        .hint_text("Enter passphrase…")
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut *self.sealed.identity_passphrase_confirm)
                        .hint_text("Confirm passphrase…")
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
            }
        });
        ui.add_space(10.0);

        if ui
            .add(
                egui::Button::new(
                    RichText::new("⚡  Generate Identity Key Pair")
                        .size(14.0)
                        .color(c_chrome(dark))
                        .strong(),
                )
                .fill(c_accent(dark))
                .min_size(Vec2::new(220.0, 32.0)),
            )
            .clicked()
        {
            self.do_identity_keygen();
        }

        show_status(ui, &self.sealed.identity_status, dark);
    }

    pub(crate) fn do_identity_keygen(&mut self) {
        if self.pq_only_active() {
            self.sealed.identity_status = OpStatus::Err(crate::pq_policy::refusal(
                crate::pq_policy::SEALED_SENDER_REASON,
            ));
            return;
        }
        let passphrase: Option<zeroize::Zeroizing<String>> = if self.sealed.identity_use_passphrase
        {
            if *self.sealed.identity_passphrase != *self.sealed.identity_passphrase_confirm {
                self.sealed.identity_status = OpStatus::Err("Passphrases do not match.".to_owned());
                return;
            }
            if self.sealed.identity_passphrase.is_empty() {
                self.sealed.identity_status =
                    OpStatus::Err("Enter a passphrase or uncheck the option.".to_owned());
                return;
            }
            Some(self.sealed.identity_passphrase.clone())
        } else {
            None
        };

        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.settings.output_dir.trim().is_empty() {
                self.sealed.identity_status =
                    OpStatus::Err("Set a default output directory in Settings first.".to_owned());
                return;
            }
            let dir = std::path::Path::new(&self.settings.output_dir);
            let force = !self.settings.confirm_overwrite;
            self.sealed.identity_status = match sealed_sender::identity_keygen(
                dir,
                force,
                passphrase.as_deref().map(String::as_str),
            ) {
                Ok(r) => OpStatus::Ok(format!(
                    "Identity keys saved to {}\nFingerprint: {}",
                    dir.display(),
                    r.pk_fingerprint,
                )),
                Err(e) => OpStatus::Err(e.to_string()),
            };
        }

        #[cfg(target_arch = "wasm32")]
        {
            match sealed_sender::identity_keygen_bytes(passphrase.as_deref().map(String::as_str)) {
                Ok(r) => {
                    crate::widgets::download_bytes("identity_pubkey.pem", r.pk_pem.as_bytes());
                    crate::widgets::download_bytes("identity_privkey.pem", r.sk_pem.as_bytes());
                    self.sealed.identity_status = OpStatus::Ok(format!(
                        "identity_pubkey.pem and identity_privkey.pem downloaded.\n\
                         Fingerprint: {}",
                        r.pk_fingerprint,
                    ));
                }
                Err(e) => self.sealed.identity_status = OpStatus::Err(e.to_string()),
            }
        }

        self.sealed.identity_passphrase.zeroize();
        self.sealed.identity_passphrase_confirm.zeroize();
    }

    // ── Seal ──────────────────────────────────────────────────────────────

    fn show_seal_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        section_label(ui, "SEAL (ENCRYPT WITH DENIABLE AUTHENTICATION)", dark);
        let mut pp_submitted = false;
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            file_row(
                ui,
                "Your identity private key (identity_privkey.pem)",
                &mut self.sealed.seal_sender_identity_key,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            pp_submitted = passphrase_row(
                ui,
                "Identity key passphrase:",
                &mut self.sealed.seal_sender_identity_passphrase,
                &mut self.sealed.seal_sender_identity_passphrase_visible,
                "Leave empty for an unencrypted key",
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "Recipient's identity public key (identity_pubkey.pem)",
                &mut self.sealed.seal_recipient_identity_pubkey,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "Recipient's encryption public key (pubkey.pem)",
                &mut self.sealed.seal_recipient_pubkey,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "File to seal and encrypt",
                &mut self.sealed.seal_input,
                "Any file",
                &[],
                dark,
            );
        });
        ui.add_space(8.0);

        let ready = self.sealed.seal_sender_identity_key.loaded()
            && self.sealed.seal_recipient_identity_pubkey.loaded()
            && self.sealed.seal_recipient_pubkey.loaded()
            && self.sealed.seal_input.loaded();
        crate::widgets::action_button(ui, "🕶  Seal", 180.0, ready, pp_submitted, dark, || {
            self.do_seal();
        });

        #[cfg(not(target_arch = "wasm32"))]
        crate::widgets::reveal_button_if_ok(
            ui,
            &self.sealed.seal_status,
            &self.sealed.seal_output_path,
            dark,
        );

        show_status(ui, &self.sealed.seal_status, dark);
    }

    pub(crate) fn do_seal(&mut self) {
        if self.pq_only_active() {
            self.sealed.seal_status = OpStatus::Err(crate::pq_policy::refusal(
                crate::pq_policy::SEALED_SENDER_REASON,
            ));
            return;
        }
        let sk_pem = match self
            .sealed
            .seal_sender_identity_key
            .as_str()
            .map(str::to_owned)
        {
            Some(s) => s,
            None => {
                self.sealed.seal_status =
                    OpStatus::Err("Load your identity private key first.".to_owned());
                return;
            }
        };
        let recipient_identity_pk_pem = match self
            .sealed
            .seal_recipient_identity_pubkey
            .as_str()
            .map(str::to_owned)
        {
            Some(s) => s,
            None => {
                self.sealed.seal_status =
                    OpStatus::Err("Load the recipient's identity public key first.".to_owned());
                return;
            }
        };
        let recipient_pubkey_pem = match self
            .sealed
            .seal_recipient_pubkey
            .recipient_pem("Load the recipient's encryption public key first.")
        {
            Ok(s) => s,
            Err(e) => {
                self.sealed.seal_status = OpStatus::Err(e);
                return;
            }
        };
        let data = match self.sealed.seal_input.data.clone() {
            Some(d) => d,
            None => {
                self.sealed.seal_status = OpStatus::Err("Choose a file to seal.".to_owned());
                return;
            }
        };
        let passphrase =
            crate::widgets::take_passphrase(&mut self.sealed.seal_sender_identity_passphrase);

        let mut output = Vec::new();
        match sealed_sender::seal_bytes(
            &sk_pem,
            passphrase.as_deref().map(String::as_str),
            &recipient_identity_pk_pem,
            &recipient_pubkey_pem,
            &data,
            &mut output,
            pqfile::format::CHUNK_SIZE,
        ) {
            Ok(()) => {
                let out_name = format!("{}.pqf", self.sealed.seal_input.name);
                #[cfg(not(target_arch = "wasm32"))]
                let native_path = Some(crate::widgets::resolve_sibling_output_path(
                    self.sealed.seal_input.path.as_deref(),
                    &out_name,
                    &self.settings.output_dir,
                    // Append, like the CLI and the Encrypt tab: replacing
                    // the extension would turn report.pdf into report.pqf,
                    // losing ".pdf" on unseal and making a.pdf and a.docx
                    // collide.
                    |p| p.with_file_name(&out_name),
                ));
                #[cfg(target_arch = "wasm32")]
                let native_path: Option<std::path::PathBuf> = None;
                #[cfg(not(target_arch = "wasm32"))]
                {
                    self.sealed.seal_output_path = native_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned());
                }
                self.sealed.seal_status = save_result(
                    &out_name,
                    &output,
                    native_path,
                    self.settings.confirm_overwrite,
                );
            }
            Err(e) => {
                self.sealed.seal_status = OpStatus::Err(e.to_string());
            }
        }
    }

    // ── Unseal ────────────────────────────────────────────────────────────

    fn show_unseal_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        section_label(ui, "UNSEAL (DECRYPT + VERIFY SENDER)", dark);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.label(
                RichText::new(
                    "No plaintext is released until the deniable-authentication tag verifies: \
                     this is fully buffered internally, same as Signdecrypt.",
                )
                .size(12.0)
                .color(c_subtext(dark)),
            );
        });
        ui.add_space(6.0);

        let mut pp_submitted = false;
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            file_row(
                ui,
                "Your decryption private key (privkey.pem)",
                &mut self.sealed.unseal_privkey,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            pp_submitted |= passphrase_row(
                ui,
                "Decryption key passphrase:",
                &mut self.sealed.unseal_privkey_passphrase,
                &mut self.sealed.unseal_privkey_passphrase_visible,
                "Leave empty for an unencrypted key",
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "Your identity private key (identity_privkey.pem)",
                &mut self.sealed.unseal_identity_key,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            pp_submitted |= passphrase_row(
                ui,
                "Identity key passphrase:",
                &mut self.sealed.unseal_identity_passphrase,
                &mut self.sealed.unseal_identity_passphrase_visible,
                "Leave empty for an unencrypted key",
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "Sender's identity public key (identity_pubkey.pem)",
                &mut self.sealed.unseal_sender_identity_pubkey,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "Sealed file (.pqf)",
                &mut self.sealed.unseal_input,
                "PQF",
                &["pqf"],
                dark,
            );
        });
        ui.add_space(8.0);

        let ready = self.sealed.unseal_privkey.loaded()
            && self.sealed.unseal_identity_key.loaded()
            && self.sealed.unseal_sender_identity_pubkey.loaded()
            && self.sealed.unseal_input.loaded();
        crate::widgets::action_button(ui, "🔓  Unseal", 180.0, ready, pp_submitted, dark, || {
            self.do_unseal();
        });

        #[cfg(not(target_arch = "wasm32"))]
        crate::widgets::reveal_button_if_ok(
            ui,
            &self.sealed.unseal_status,
            &self.sealed.unseal_output_path,
            dark,
        );

        if let OpStatus::Err(m) = &self.sealed.unseal_status {
            if m.contains("authentication failed") {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "The claimed sender's identity key did not produce a matching tag. \
                         Either the file was not sealed for you, or the sender identity is wrong.",
                    )
                    .size(12.0)
                    .color(c_yellow(dark)),
                );
            }
        }

        show_status(ui, &self.sealed.unseal_status, dark);
    }

    pub(crate) fn do_unseal(&mut self) {
        if self.pq_only_active() {
            self.sealed.unseal_status = OpStatus::Err(crate::pq_policy::refusal(
                crate::pq_policy::SEALED_SENDER_REASON,
            ));
            return;
        }
        let priv_pem = match self
            .sealed
            .unseal_privkey
            .as_str()
            .map(|s| zeroize::Zeroizing::new(s.to_owned()))
        {
            Some(s) => s,
            None => {
                self.sealed.unseal_status =
                    OpStatus::Err("Load your decryption private key first.".to_owned());
                return;
            }
        };
        let identity_sk_pem = match self.sealed.unseal_identity_key.as_str().map(str::to_owned) {
            Some(s) => s,
            None => {
                self.sealed.unseal_status =
                    OpStatus::Err("Load your identity private key first.".to_owned());
                return;
            }
        };
        let sender_identity_pk_pem = match self
            .sealed
            .unseal_sender_identity_pubkey
            .as_str()
            .map(str::to_owned)
        {
            Some(s) => s,
            None => {
                self.sealed.unseal_status =
                    OpStatus::Err("Load the sender's identity public key first.".to_owned());
                return;
            }
        };
        let data = match self.sealed.unseal_input.data.clone() {
            Some(d) => d,
            None => {
                self.sealed.unseal_status =
                    OpStatus::Err("Choose a sealed .pqf file first.".to_owned());
                return;
            }
        };
        let passphrase =
            crate::widgets::take_passphrase(&mut self.sealed.unseal_privkey_passphrase);
        let identity_passphrase =
            crate::widgets::take_passphrase(&mut self.sealed.unseal_identity_passphrase);

        match sealed_sender::unseal_bytes(
            &priv_pem,
            passphrase.as_deref().map(String::as_str),
            &identity_sk_pem,
            identity_passphrase.as_deref().map(String::as_str),
            &sender_identity_pk_pem,
            data.as_slice(),
        ) {
            Ok(plaintext) => {
                let out_name = self
                    .sealed
                    .unseal_input
                    .name
                    .strip_suffix(".pqf")
                    .unwrap_or(&self.sealed.unseal_input.name)
                    .to_owned();
                #[cfg(not(target_arch = "wasm32"))]
                let native_path = Some(crate::widgets::resolve_sibling_output_path(
                    self.sealed.unseal_input.path.as_deref(),
                    &out_name,
                    &self.settings.output_dir,
                    |p| p.with_extension(""),
                ));
                #[cfg(target_arch = "wasm32")]
                let native_path: Option<std::path::PathBuf> = None;
                #[cfg(not(target_arch = "wasm32"))]
                {
                    self.sealed.unseal_output_path = native_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned());
                }
                self.sealed.unseal_status = save_result(
                    &out_name,
                    &plaintext,
                    native_path,
                    self.settings.confirm_overwrite,
                );
            }
            Err(e) => {
                self.sealed.unseal_status = OpStatus::Err(e.to_string());
            }
        }
    }
}
