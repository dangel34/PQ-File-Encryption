use crate::app::PqfileApp;
use crate::colors::{c_accent, c_card, c_chrome, c_overlay, c_subtext, c_surface1};
use crate::types::{OpStatus, StegoSubTab};
use crate::widgets::{
    card, file_row, passphrase_row, save_result, save_result_private, section_label, seg_tabs,
    show_status,
};
use eframe::egui::{self, RichText, Vec2};
use pqfile::stego;
use zeroize::{Zeroize, Zeroizing};

/// Keys tab: Steganographic Key Backup panel state (Bury / Exhume).
pub(crate) struct StegoState {
    pub(crate) sub_tab: StegoSubTab,
    pub(crate) bury_cover: crate::types::FileInput,
    pub(crate) bury_payload: crate::types::FileInput,
    pub(crate) bury_passphrase: zeroize::Zeroizing<String>,
    pub(crate) bury_passphrase_confirm: zeroize::Zeroizing<String>,
    pub(crate) bury_passphrase_visible: bool,
    pub(crate) bury_status: crate::types::OpStatus,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) bury_output_path: Option<String>,
    pub(crate) exhume_image: crate::types::FileInput,
    pub(crate) exhume_filename: String,
    pub(crate) exhume_passphrase: zeroize::Zeroizing<String>,
    pub(crate) exhume_passphrase_visible: bool,
    pub(crate) exhume_status: crate::types::OpStatus,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) exhume_output_path: Option<String>,
}

impl Default for StegoState {
    fn default() -> Self {
        Self {
            sub_tab: StegoSubTab::default(),
            bury_cover: Default::default(),
            bury_payload: Default::default(),
            bury_passphrase: Default::default(),
            bury_passphrase_confirm: Default::default(),
            bury_passphrase_visible: false,
            bury_status: crate::types::OpStatus::None,
            bury_output_path: None,
            exhume_image: Default::default(),
            exhume_filename: "recovered".to_owned(),
            exhume_passphrase: Default::default(),
            exhume_passphrase_visible: false,
            exhume_status: crate::types::OpStatus::None,
            exhume_output_path: None,
        }
    }
}

impl PqfileApp {
    pub(crate) fn show_stego_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        ui.label(
            RichText::new(
                "Hide a file inside a cover image's pixel data, or recover one previously \
                 hidden. The passphrase keys detection itself: without it, nothing embedded \
                 in the image reveals that a payload is present, and a wrong passphrase is \
                 indistinguishable from a plain photo. A statistical analysis of the image's \
                 noise can still suggest something is embedded, so this is a \
                 plausible-deniability backup, not a steganalysis-hardened one.",
            )
            .size(12.0)
            .color(c_subtext(dark)),
        );
        ui.add_space(8.0);
        seg_tabs(
            ui,
            &mut self.stego.sub_tab,
            &[("Bury", StegoSubTab::Bury), ("Exhume", StegoSubTab::Exhume)],
            dark,
        );
        match self.stego.sub_tab {
            StegoSubTab::Bury => self.show_stego_bury_section(ui, dark),
            StegoSubTab::Exhume => self.show_stego_exhume_section(ui, dark),
        }
    }

    // ── Bury ──────────────────────────────────────────────────────────────

    fn show_stego_bury_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        section_label(ui, "BURY (HIDE A FILE INSIDE AN IMAGE)", dark);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            file_row(
                ui,
                "Cover image",
                &mut self.stego.bury_cover,
                "Image",
                &["png", "jpg", "jpeg"],
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "File to hide (ideally passphrase-encrypted)",
                &mut self.stego.bury_payload,
                "Any file",
                &[],
                dark,
            );
            ui.add_space(4.0);
            let mut visible = self.stego.bury_passphrase_visible;
            passphrase_row(
                ui,
                "Passphrase:",
                &mut self.stego.bury_passphrase,
                &mut visible,
                "keys detection and recovery",
                dark,
            );
            passphrase_row(
                ui,
                "Confirm:",
                &mut self.stego.bury_passphrase_confirm,
                &mut visible,
                "repeat passphrase",
                dark,
            );
            self.stego.bury_passphrase_visible = visible;
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Output is always a lossless PNG regardless of the cover's original format - \
                 LSB embedding cannot survive a JPEG re-encode. If the passphrase is lost, \
                 the hidden file is unrecoverable.",
            )
            .size(11.5)
            .color(c_overlay(dark)),
        );
        ui.add_space(8.0);

        let ready = self.stego.bury_cover.loaded()
            && self.stego.bury_payload.loaded()
            && !self.stego.bury_passphrase.is_empty();
        if ui
            .add_enabled(
                ready,
                egui::Button::new(
                    RichText::new("🖼  Bury")
                        .size(14.0)
                        .color(c_chrome(dark))
                        .strong(),
                )
                .fill(c_accent(dark))
                .min_size(Vec2::new(160.0, 32.0)),
            )
            .on_disabled_hover_text("Load a cover image and a file to hide, and set a passphrase.")
            .clicked()
        {
            self.do_stego_bury();
        }

        #[cfg(not(target_arch = "wasm32"))]
        crate::widgets::reveal_button_if_ok(
            ui,
            &self.stego.bury_status,
            &self.stego.bury_output_path,
            dark,
        );

        show_status(ui, &self.stego.bury_status, dark);
    }

    pub(crate) fn do_stego_bury(&mut self) {
        let cover = match self.stego.bury_cover.data.clone() {
            Some(d) => d,
            None => {
                self.stego.bury_status = OpStatus::Err("Load a cover image first.".to_owned());
                return;
            }
        };
        // The payload is nominally key material: keep the working copy zeroized.
        let payload = match self.stego.bury_payload.data.clone() {
            Some(d) => Zeroizing::new(d),
            None => {
                self.stego.bury_status = OpStatus::Err("Choose a file to hide first.".to_owned());
                return;
            }
        };
        if *self.stego.bury_passphrase != *self.stego.bury_passphrase_confirm {
            self.stego.bury_status = OpStatus::Err("Passphrases do not match.".to_owned());
            return;
        }

        // Consumed from here on: the fields are wiped whatever the outcome.
        let passphrase = std::mem::take(&mut self.stego.bury_passphrase);
        self.stego.bury_passphrase_confirm.zeroize();
        match stego::bury(&cover, &payload, &passphrase) {
            Ok(png_bytes) => {
                let stem = file_stem(&self.stego.bury_payload.name);
                let out_name = format!("{stem}-hidden.png");
                #[cfg(not(target_arch = "wasm32"))]
                let native_path = Some(crate::widgets::resolve_sibling_output_path(
                    self.stego.bury_cover.path.as_deref(),
                    &out_name,
                    &self.settings.output_dir,
                    |p| p.with_file_name(&out_name),
                ));
                #[cfg(target_arch = "wasm32")]
                let native_path: Option<std::path::PathBuf> = None;
                #[cfg(not(target_arch = "wasm32"))]
                {
                    self.stego.bury_output_path = native_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned());
                }
                self.stego.bury_status = save_result(
                    &out_name,
                    &png_bytes,
                    native_path,
                    self.settings.confirm_overwrite,
                );
            }
            Err(e) => {
                self.stego.bury_status = OpStatus::Err(e.to_string());
            }
        }
    }

    // ── Exhume ────────────────────────────────────────────────────────────

    fn show_stego_exhume_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        section_label(ui, "EXHUME (RECOVER A HIDDEN FILE)", dark);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            file_row(
                ui,
                "Image produced by Bury",
                &mut self.stego.exhume_image,
                "Image",
                &["png"],
                dark,
            );
            ui.add_space(4.0);
            passphrase_row(
                ui,
                "Passphrase:",
                &mut self.stego.exhume_passphrase,
                &mut self.stego.exhume_passphrase_visible,
                "as set at bury time",
                dark,
            );
            ui.add_space(4.0);
            let row_w = ui.available_width();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Output filename:")
                        .size(13.0)
                        .color(c_subtext(dark)),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.stego.exhume_filename)
                        .desired_width(row_w),
                );
            });
        });
        ui.add_space(8.0);

        let ready = self.stego.exhume_image.loaded() && !self.stego.exhume_passphrase.is_empty();
        if ui
            .add_enabled(
                ready,
                egui::Button::new(
                    RichText::new("🔎  Exhume")
                        .size(14.0)
                        .color(c_chrome(dark))
                        .strong(),
                )
                .fill(c_accent(dark))
                .min_size(Vec2::new(160.0, 32.0)),
            )
            .on_disabled_hover_text(
                "Load an image previously produced by Bury and enter its passphrase.",
            )
            .clicked()
        {
            self.do_stego_exhume();
        }

        #[cfg(not(target_arch = "wasm32"))]
        crate::widgets::reveal_button_if_ok(
            ui,
            &self.stego.exhume_status,
            &self.stego.exhume_output_path,
            dark,
        );

        show_status(ui, &self.stego.exhume_status, dark);
    }

    pub(crate) fn do_stego_exhume(&mut self) {
        let image = match self.stego.exhume_image.data.clone() {
            Some(d) => d,
            None => {
                self.stego.exhume_status = OpStatus::Err("Load an image first.".to_owned());
                return;
            }
        };

        // Consumed from here on: the field is wiped whatever the outcome.
        let passphrase = std::mem::take(&mut self.stego.exhume_passphrase);
        match stego::exhume(&image, &passphrase) {
            Ok(recovered) => {
                // Typically a private key: keep the in-memory copy zeroized.
                let recovered = Zeroizing::new(recovered);
                let out_name = if self.stego.exhume_filename.trim().is_empty() {
                    "recovered".to_owned()
                } else {
                    self.stego.exhume_filename.trim().to_owned()
                };
                #[cfg(not(target_arch = "wasm32"))]
                let native_path = Some(crate::widgets::resolve_sibling_output_path(
                    self.stego.exhume_image.path.as_deref(),
                    &out_name,
                    &self.settings.output_dir,
                    |p| p.with_file_name(&out_name),
                ));
                #[cfg(target_arch = "wasm32")]
                let native_path: Option<std::path::PathBuf> = None;
                #[cfg(not(target_arch = "wasm32"))]
                {
                    self.stego.exhume_output_path = native_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned());
                }
                self.stego.exhume_status = save_result_private(
                    &out_name,
                    &recovered,
                    native_path,
                    self.settings.confirm_overwrite,
                );
            }
            Err(e) => {
                self.stego.exhume_status = OpStatus::Err(e.to_string());
            }
        }
    }
}

fn file_stem(name: &str) -> &str {
    std::path::Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
}
