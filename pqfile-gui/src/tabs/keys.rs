use crate::app::PqfileApp;
#[cfg(not(target_arch = "wasm32"))]
use crate::colors::{c_accent, c_chrome, c_overlay, c_red, c_surface0, c_text, c_yellow};
use crate::colors::{c_card, c_subtext, c_surface1};
use crate::types::Tab;
#[cfg(not(target_arch = "wasm32"))]
use crate::types::{expiry_days_remaining, read_pem_expiry};
#[cfg(not(target_arch = "wasm32"))]
use crate::types::{pem_variant_name, RecipientEntry};
use crate::widgets::{card, tab_heading_help};
#[cfg(not(target_arch = "wasm32"))]
use crate::widgets::{copy_text_btn, section_label};
use eframe::egui::{self, RichText};
#[cfg(not(target_arch = "wasm32"))]
use eframe::egui::{Color32, Stroke, Vec2};

#[cfg(not(target_arch = "wasm32"))]
enum KeyAction {
    Remove(usize),
    LoadPub(usize),
    LoadPriv(usize),
    Renew(usize),
}

/// Keys tab state: the saved key list (native) or saved public keys (web).
#[derive(Default)]
pub(crate) struct KeysState {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) entries: Vec<crate::types::KeyEntry>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) filter: String,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) sort: crate::types::KeySortOrder,
    /// WASM-only: public keys persisted via localStorage. Each entry is (label, pem).
    #[cfg(target_arch = "wasm32")]
    pub(crate) wasm_saved_pubkeys: Vec<(String, String)>,
}

impl PqfileApp {
    pub(crate) fn show_keys(&mut self, ui: &mut egui::Ui, dark: bool) {
        if tab_heading_help(ui, "Key Management", dark) {
            self.help_modal_open = Some(Tab::Keys);
        }
        ui.label(
            RichText::new(
                "Remember key pairs for quick access, change passphrases, and revoke keys.",
            )
            .size(13.0)
            .color(c_subtext(dark)),
        );
        ui.add_space(14.0);

        #[cfg(not(target_arch = "wasm32"))]
        self.show_keys_native(ui, dark);

        #[cfg(target_arch = "wasm32")]
        self.show_keys_wasm(ui, dark);

        ui.add_space(20.0);
        egui::CollapsingHeader::new("📜  Issue / Verify Certificate")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(8.0);
                self.show_cert_section(ui, dark);
            });

        #[cfg(feature = "stego")]
        {
            ui.add_space(8.0);
            egui::CollapsingHeader::new("🖼  Steganographic Key Backup")
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(8.0);
                    self.show_stego_section(ui, dark);
                });
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn show_keys_wasm(&mut self, ui: &mut egui::Ui, dark: bool) {
        use crate::colors::{c_accent, c_chrome, c_overlay, c_surface0, c_text};
        use crate::types::RecipientEntry;
        use crate::widgets::section_label;

        section_label(ui, "REMEMBERED PUBLIC KEYS", dark);
        ui.label(
            RichText::new(
                "Public keys saved here persist across sessions in browser localStorage \
                 and can be loaded into Encrypt at any time.",
            )
            .size(12.0)
            .color(c_subtext(dark)),
        );
        ui.add_space(6.0);

        card(ui, c_card(dark), c_surface1(dark), |ui| {
            if self.keys.wasm_saved_pubkeys.is_empty() {
                ui.label(
                    RichText::new(
                        "No saved keys yet. Use the ☆ Remember button in the Encrypt tab \
                         recipients list to save a public key here.",
                    )
                    .size(13.0)
                    .color(c_subtext(dark)),
                );
            } else {
                let mut forget_idx: Option<usize> = None;
                let mut use_idx: Option<usize> = None;
                for (i, (label, _pem)) in self.keys.wasm_saved_pubkeys.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(label).size(13.0).color(c_text(dark)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Forget").size(11.5).color(c_overlay(dark)),
                                    )
                                    .fill(c_surface0(dark)),
                                )
                                .on_hover_text("Remove from saved keys")
                                .clicked()
                            {
                                forget_idx = Some(i);
                            }
                            ui.add_space(4.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("🔒 Use for Encrypt")
                                            .size(11.5)
                                            .color(c_chrome(dark)),
                                    )
                                    .fill(c_accent(dark)),
                                )
                                .on_hover_text(
                                    "Add to Encrypt recipients and switch to Encrypt tab",
                                )
                                .clicked()
                            {
                                use_idx = Some(i);
                            }
                        });
                    });
                }
                if let Some(i) = forget_idx {
                    self.keys.wasm_saved_pubkeys.remove(i);
                }
                if let Some(i) = use_idx {
                    if let Some((label, pem)) = self.keys.wasm_saved_pubkeys.get(i) {
                        let label = label.clone();
                        let pem = pem.clone();
                        let variant_name = crate::types::pem_variant_name(&pem);
                        if !self.encrypt.recipients.iter().any(|r| r.pem == pem) {
                            self.encrypt.recipients.push(RecipientEntry {
                                name: label,
                                pem,
                                variant_name,
                            });
                        }
                        self.tab = crate::types::Tab::Encrypt;
                    }
                }
            }
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn show_keys_native(&mut self, ui: &mut egui::Ui, dark: bool) {
        use crate::types::{expiry_days_remaining, KeyEntry, KeySortOrder};
        use pqfile::keygen;

        section_label(ui, "KEY PAIRS", dark);

        let mut action: Option<KeyAction> = None;

        // Search + sort row - only worth showing once there's more than a
        // couple of keys to scan through.
        if self.keys.entries.len() > 2 {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.keys.filter)
                        .hint_text("Filter by name or fingerprint\u{2026}")
                        .desired_width(220.0),
                );
                ui.add_space(8.0);
                egui::ComboBox::from_id_salt("keys_sort_order")
                    .selected_text(match self.keys.sort {
                        KeySortOrder::NameAsc => "Name (A-Z)",
                        KeySortOrder::NameDesc => "Name (Z-A)",
                        KeySortOrder::ExpirySoonest => "Expiry (soonest)",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.keys.sort,
                            KeySortOrder::NameAsc,
                            "Name (A-Z)",
                        );
                        ui.selectable_value(
                            &mut self.keys.sort,
                            KeySortOrder::NameDesc,
                            "Name (Z-A)",
                        );
                        ui.selectable_value(
                            &mut self.keys.sort,
                            KeySortOrder::ExpirySoonest,
                            "Expiry (soonest)",
                        );
                    });
            });
            ui.add_space(8.0);
        }

        // Read each key's expiry once up front (needed for both the sort and
        // the row itself), then filter/sort by *original* index so the
        // actions below (which index into `self.keys.entries` directly) stay correct.
        let mut rows: Vec<(usize, Option<String>)> = self
            .keys
            .entries
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                let expiry = std::fs::read_to_string(&entry.pubkey_path)
                    .ok()
                    .as_deref()
                    .and_then(read_pem_expiry);
                (i, expiry)
            })
            .filter(|(i, _)| {
                if self.keys.filter.is_empty() {
                    return true;
                }
                let needle = self.keys.filter.to_lowercase();
                let entry = &self.keys.entries[*i];
                entry.label.to_lowercase().contains(&needle)
                    || entry.fingerprint.to_lowercase().contains(&needle)
            })
            .collect();

        match self.keys.sort {
            KeySortOrder::NameAsc => {
                rows.sort_by(|a, b| {
                    self.keys.entries[a.0]
                        .label
                        .to_lowercase()
                        .cmp(&self.keys.entries[b.0].label.to_lowercase())
                });
            }
            KeySortOrder::NameDesc => {
                rows.sort_by(|a, b| {
                    self.keys.entries[b.0]
                        .label
                        .to_lowercase()
                        .cmp(&self.keys.entries[a.0].label.to_lowercase())
                });
            }
            KeySortOrder::ExpirySoonest => {
                rows.sort_by_key(|(_, expiry)| {
                    expiry
                        .as_deref()
                        .and_then(expiry_days_remaining)
                        .unwrap_or(i64::MAX)
                });
            }
        }

        card(ui, c_card(dark), c_surface1(dark), |ui| {
            if self.keys.entries.is_empty() {
                ui.label(
                    RichText::new("No keys remembered yet. Import a key pair to get started.")
                        .size(13.0)
                        .color(c_overlay(dark)),
                );
            } else if rows.is_empty() {
                ui.label(
                    RichText::new("No keys match this filter.")
                        .size(13.0)
                        .color(c_overlay(dark)),
                );
            } else {
                let n = rows.len();
                for (row_pos, (i, expiry)) in rows.iter().enumerate() {
                    ui.add_space(if row_pos == 0 { 0.0 } else { 10.0 });
                    let entry = &self.keys.entries[*i];
                    let row_action = key_entry_row(ui, *i, entry, expiry.as_deref(), dark);
                    if action.is_none() {
                        action = row_action;
                    }
                    if row_pos + 1 < n {
                        ui.add_space(6.0);
                        ui.separator();
                    }
                }
            }
        });

        match action {
            Some(KeyAction::Remove(i)) => {
                self.keys.entries.remove(i);
            }
            Some(KeyAction::LoadPub(i)) => self.apply_load_pub(i),
            Some(KeyAction::LoadPriv(i)) => self.apply_load_priv(i),
            Some(KeyAction::Renew(i)) => self.apply_renew(i),
            None => {}
        }

        ui.add_space(14.0);

        if ui
            .add(
                egui::Button::new(
                    RichText::new("+ Import Key Pair…")
                        .size(14.0)
                        .color(c_chrome(dark))
                        .strong(),
                )
                .fill(c_accent(dark))
                .min_size(Vec2::new(160.0, 32.0)),
            )
            .clicked()
        {
            if let Some(dir) = rfd::FileDialog::new()
                .set_title("Select the folder containing pubkey.pem")
                .pick_folder()
            {
                let pub_path = dir.join("pubkey.pem");
                if pub_path.exists() {
                    if let Ok(pub_pem) = std::fs::read_to_string(&pub_path) {
                        let fp = keygen::fingerprint_pem(&pub_pem);
                        let priv_path = dir.join("privkey.pem");
                        let privkey_path = if priv_path.exists() {
                            Some(priv_path)
                        } else {
                            None
                        };
                        let label = dir
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "Keys".to_owned());
                        if !self.keys.entries.iter().any(|k| k.pubkey_path == pub_path) {
                            self.toasts
                                .success(format!("Imported key pair \"{label}\"."));
                            self.keys.entries.push(KeyEntry {
                                label,
                                pubkey_path: pub_path,
                                privkey_path,
                                fingerprint: fp,
                            });
                        }
                    }
                }
            }
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Select the folder that contains pubkey.pem (and optionally privkey.pem).",
            )
            .size(12.0)
            .color(c_overlay(dark)),
        );

        ui.add_space(20.0);
        egui::CollapsingHeader::new("🔑  Change Passphrase")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(8.0);
                self.show_repassphrase_section(ui, dark);
            });
        ui.add_space(8.0);
        egui::CollapsingHeader::new("📤  Export to age")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(8.0);
                self.show_age_export_section(ui, dark);
            });
        ui.add_space(8.0);
        egui::CollapsingHeader::new("🚫  Revoke Key")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(8.0);
                self.show_revoke_section(ui, dark);
            });
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn apply_load_pub(&mut self, i: usize) {
        let path = self.keys.entries[i].pubkey_path.clone();
        // Use the key's label as the recipient display name.
        let label = self.keys.entries[i].label.clone();
        if let Ok(data) = std::fs::read(&path) {
            if let Ok(pem_str) = String::from_utf8(data) {
                if !self.encrypt.recipients.iter().any(|r| r.pem == pem_str) {
                    let variant_name = pem_variant_name(&pem_str);
                    self.encrypt.recipients.push(RecipientEntry {
                        name: label,
                        pem: pem_str,
                        variant_name,
                    });
                }
                self.tab = Tab::Encrypt;
            }
        }
    }

    /// Switch to the Keygen tab pre-filled with a new label derived from the
    /// key's, so the user can generate a replacement. Not the same label: the
    /// credential store refuses to overwrite an existing key, since that would
    /// destroy the old seed and every file encrypted to it.
    #[cfg(not(target_arch = "wasm32"))]
    fn apply_renew(&mut self, i: usize) {
        use crate::types::Tab;
        self.keygen.hardware_label = renewed_label(&self.keys.entries[i].label);
        self.tab = Tab::Keygen;
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn apply_load_priv(&mut self, i: usize) {
        if let Some(path) = self.keys.entries[i].privkey_path.clone() {
            if let Ok(data) = std::fs::read(&path) {
                self.decrypt.privkey.name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "privkey.pem".to_owned());
                self.decrypt.privkey.data = Some(data);
                self.decrypt.privkey.path = Some(path);
                self.tab = Tab::Decrypt;
            }
        }
    }
}

/// The label a renewed hardware key gets: `name-2` for `name`, `name-3` for
/// `name-2`, and so on. The credential store refuses a label that's taken,
/// so the old key (and the files encrypted to it) survives the renewal.
#[cfg(not(target_arch = "wasm32"))]
fn renewed_label(label: &str) -> String {
    if let Some((stem, digits)) = label.rsplit_once('-') {
        // Only a plain number with no leading zero counts as a counter.
        if !stem.is_empty() && !digits.starts_with('0') {
            if let Ok(n) = digits.parse::<u32>() {
                if n < u32::MAX {
                    return format!("{stem}-{}", n + 1);
                }
            }
        }
    }
    format!("{label}-2")
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod renew_tests {
    use super::renewed_label;

    #[test]
    fn renewed_labels_never_reuse_the_old_one() {
        assert_eq!(renewed_label("work"), "work-2");
        assert_eq!(renewed_label("work-2"), "work-3");
        assert_eq!(renewed_label("work-key-9"), "work-key-10");
        assert_eq!(renewed_label("backup-2026"), "backup-2027");
        assert_eq!(renewed_label("-5"), "-5-2");
        assert_eq!(renewed_label("x-"), "x--2");
        assert_eq!(renewed_label("x-007"), "x-007-2");
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn key_entry_row(
    ui: &mut egui::Ui,
    i: usize,
    entry: &crate::types::KeyEntry,
    expiry: Option<&str>,
    dark: bool,
) -> Option<KeyAction> {
    use crate::colors::c_green;

    let pub_exists = entry.pubkey_path.exists();
    let priv_exists = entry
        .privkey_path
        .as_ref()
        .map(|p| p.exists())
        .unwrap_or(false);
    let mut action: Option<KeyAction> = None;

    // Compute expiry status.
    let expiry_info: Option<(String, egui::Color32)> = expiry.and_then(|date| {
        let days = expiry_days_remaining(date)?;
        let (label, color) = if days < 0 {
            (
                format!("✖ Expired {date} ({} days ago)", -days),
                c_red(dark),
            )
        } else if days <= 30 {
            (
                format!(
                    "⚠ Expires {date} (in {days} day{})",
                    if days == 1 { "" } else { "s" }
                ),
                c_yellow(dark),
            )
        } else {
            (
                format!(
                    "Expires {date} (in {days} day{})",
                    if days == 1 { "" } else { "s" }
                ),
                c_green(dark),
            )
        };
        Some((label, color))
    });

    ui.horizontal(|ui| {
        fingerprint_identicon(ui, &entry.fingerprint, dark);
        ui.add_space(6.0);
        ui.vertical(|ui| {
            ui.label(
                RichText::new(&entry.label)
                    .size(13.0)
                    .color(c_text(dark))
                    .strong(),
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(&entry.fingerprint)
                        .size(12.0)
                        .monospace()
                        .color(c_subtext(dark)),
                );
                copy_text_btn(ui, &entry.fingerprint, dark);
            });
            if let Some((label, color)) = &expiry_info {
                ui.label(RichText::new(label).size(11.5).color(*color));
            }
            if !pub_exists {
                ui.label(
                    RichText::new("⚠ pubkey.pem not found")
                        .size(11.0)
                        .color(c_red(dark)),
                );
            } else {
                let path_str = entry
                    .pubkey_path
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                ui.label(RichText::new(&path_str).size(11.0).color(c_overlay(dark)));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let resp = ui
                .add(
                    egui::Button::new(RichText::new("x").size(11.0).color(c_overlay(dark)))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                )
                .on_hover_text("Remove from list");
            // "x" alone isn't a useful accessible name, and on_hover_text is
            // mouse-only tooltip text AccessKit never sees.
            resp.widget_info(|| {
                egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), "Remove from list")
            });
            if resp.clicked() {
                action = Some(KeyAction::Remove(i));
            }
            ui.add_space(4.0);
            // Show Renew button when key is expired or near expiry.
            let show_renew = expiry_info
                .as_ref()
                .map(|(_, _)| {
                    expiry
                        .and_then(expiry_days_remaining)
                        .map(|d| d <= 30)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if show_renew {
                if ui
                    .add(
                        egui::Button::new(RichText::new("↺ Renew").size(12.0).color(c_text(dark)))
                            .fill(c_surface0(dark))
                            .min_size(Vec2::new(70.0, 24.0)),
                    )
                    .on_hover_text(
                        "Open the Keygen tab to make a replacement key under a new label                          (this key's label plus a number). The old key is kept, so files                          encrypted to it stay readable.",
                    )
                    .clicked()
                {
                    action = Some(KeyAction::Renew(i));
                }
                ui.add_space(4.0);
            }
            if ui
                .add_enabled(
                    priv_exists,
                    egui::Button::new(RichText::new("🔓 Decrypt").size(12.0).color(c_text(dark)))
                        .fill(c_surface0(dark))
                        .min_size(Vec2::new(80.0, 24.0)),
                )
                .on_hover_text("Load private key into Decrypt tab")
                .clicked()
            {
                action = Some(KeyAction::LoadPriv(i));
            }
            ui.add_space(4.0);
            if ui
                .add_enabled(
                    pub_exists,
                    egui::Button::new(RichText::new("🔒 Encrypt").size(12.0).color(c_text(dark)))
                        .fill(c_surface0(dark))
                        .min_size(Vec2::new(80.0, 24.0)),
                )
                .on_hover_text("Load public key into Encrypt tab")
                .clicked()
            {
                action = Some(KeyAction::LoadPub(i));
            }
        });
    });
    action
}

/// Draw a small 5×5 identicon derived from a fingerprint hex string.
/// Each key gets a unique color+pattern so they are visually distinct at a glance.
#[cfg(not(target_arch = "wasm32"))]
fn fingerprint_identicon(ui: &mut egui::Ui, fingerprint: &str, dark: bool) {
    const CELL: f32 = 5.0;
    const GRID: usize = 5;
    const PAD: f32 = 2.0;
    let total = PAD * 2.0 + GRID as f32 * CELL;

    let hex_bytes: Vec<u8> = fingerprint
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .as_bytes()
        .chunks(2)
        .filter_map(|ch| u8::from_str_radix(std::str::from_utf8(ch).ok()?, 16).ok())
        .collect();

    let (rect, _) = ui.allocate_exact_size(egui::vec2(total, total), egui::Sense::hover());
    if !ui.is_rect_visible(rect) || hex_bytes.len() < 4 {
        return;
    }

    let hue = hex_bytes[0] as f32 / 255.0;
    let (fg_v, bg_v) = if dark { (0.80, 0.18) } else { (0.65, 0.88) };
    let on_color: egui::Color32 = egui::epaint::Hsva {
        h: hue,
        s: 0.65,
        v: fg_v,
        a: 1.0,
    }
    .into();
    let bg_color: egui::Color32 = egui::epaint::Hsva {
        h: hue,
        s: 0.15,
        v: bg_v,
        a: 1.0,
    }
    .into();

    let painter = ui.painter();
    painter.rect_filled(rect, 3.0, bg_color);

    // 5×5 grid with left-right symmetry: 15 unique cells (5 rows × 3 left cols mirrored).
    for row in 0..GRID {
        for col in 0..GRID {
            let sym_col = col.min(GRID - 1 - col);
            let bit_idx = row * 3 + sym_col;
            let byte_idx = 1 + bit_idx / 8;
            let bit_pos = bit_idx % 8;
            let on = hex_bytes
                .get(byte_idx)
                .map(|b| (b >> bit_pos) & 1 == 1)
                .unwrap_or(false);
            if on {
                let x = rect.min.x + PAD + col as f32 * CELL;
                let y = rect.min.y + PAD + row as f32 * CELL;
                painter.rect_filled(
                    egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(CELL - 1.0, CELL - 1.0)),
                    1.0,
                    on_color,
                );
            }
        }
    }
}
