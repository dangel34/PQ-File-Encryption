use crate::colors::{
    c_accent, c_bg, c_card, c_chrome, c_overlay, c_subtext, c_surface0, c_surface1, c_text,
};
use crate::tabs::archive::ArchiveState;
use crate::tabs::cert::CertState;
use crate::tabs::decrypt::DecryptState;
use crate::tabs::doctor::DoctorState;
use crate::tabs::encrypt::EncryptState;
use crate::tabs::keygen::KeygenState;
use crate::tabs::keys::KeysState;
use crate::tabs::sealed_sender::SealedSenderState;
use crate::tabs::shamir::ShamirState;
use crate::tabs::sign::SignState;
use crate::tabs::signcrypt::SigncryptState;
#[cfg(feature = "stego")]
use crate::tabs::stego::StegoState;
use crate::tabs::tools::{ClipboardState, KeyToolsState};
use crate::theme::apply_theme;
use crate::types::{
    pem_variant_name, tab_label, BatchPending, FileInput, MultiFileEntry, OpStatus, PickedFile,
    RecipientEntry, Settings, Tab,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::types::{KeyEntry, WatchLogEntry, WatchLogLevel};
use crate::widgets::{bullet, card, kv_row, section_label, tab_btn};
use crate::APP_VERSION;
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
#[cfg(target_arch = "wasm32")]
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;
#[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
use zeroize::Zeroizing;

/// Handle to a running watchfolder thread.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct WatchHandle {
    /// New encrypted-file paths written by the watcher (populated by the bg thread).
    pub(crate) log_rx: std::sync::mpsc::Receiver<WatchLogEntry>,
    /// Set to `true` by the UI thread to request the watcher stop.
    pub(crate) stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// State for the QR code modal window.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct QrModal {
    pub(crate) title: String,
    pub(crate) texture: egui::TextureHandle,
    pub(crate) data: String,
}

/// A finished web drag-and-drop read: target tab, file name, contents.
#[cfg(target_arch = "wasm32")]
type DroppedFileRead = (Tab, String, Vec<u8>);

/// Top-level application state. Each tab owns its own state struct, defined
/// next to that tab's UI in `src/tabs/*.rs`; this struct only holds one
/// field per tab plus the genuinely app-wide bits (settings, modals, toasts,
/// recent-file lists, and the saved key list).
#[derive(Default)]
pub struct PqfileApp {
    pub(crate) tab: Tab,
    pub(crate) show_about: bool,
    pub(crate) show_legal: bool,
    pub(crate) help_modal_open: Option<Tab>,
    pub(crate) settings: Settings,
    /// `PQFILE_PQC_REQUIRED`, read once at startup (desktop only). When set
    /// it overrides `settings.pq_only` for the session; see `pq_policy.rs`.
    pub(crate) pq_only_env: Option<bool>,
    pub(crate) app_icon: Option<egui::TextureHandle>,
    /// Passphrase for the audit signing key, if it's passphrase-protected.
    /// Deliberately *not* part of `Settings` - never persisted to disk,
    /// re-entered each session, like every other in-memory-only secret here.
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    pub(crate) audit_key_passphrase: Zeroizing<String>,

    // ── Per-tab state ─────────────────────────────────────────────────────
    pub(crate) keygen: KeygenState,
    pub(crate) encrypt: EncryptState,
    pub(crate) decrypt: DecryptState,
    pub(crate) doctor: DoctorState,
    pub(crate) sign: SignState,
    pub(crate) signcrypt: SigncryptState,
    pub(crate) sealed: SealedSenderState,
    pub(crate) archive: ArchiveState,
    pub(crate) shamir: ShamirState,
    pub(crate) keys: KeysState,
    pub(crate) key_tools: KeyToolsState,
    pub(crate) cert: CertState,
    #[cfg(feature = "stego")]
    pub(crate) stego: StegoState,
    pub(crate) clipboard: ClipboardState,
    pub(crate) palette: crate::command_palette::PaletteState,
    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
    pub(crate) fido2_enroll: crate::tabs::fido2_ui::Fido2EnrollState,
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn_enroll: crate::tabs::webauthn_ui::WebAuthnEnrollState,

    #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
    pub(crate) update_check_status: Option<Result<crate::update_check::UpdateInfo, String>>,
    #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
    pub(crate) update_check_pending: Option<crate::update_check::UpdateCheckPending>,
    /// Set once the automatic startup check (if enabled in Settings) has
    /// fired, so it only ever runs once per launch.
    #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
    pub(crate) update_check_auto_fired: bool,

    #[cfg(target_arch = "wasm32")]
    loader_hidden: bool,
    /// Drag-and-drop reads finished by an in-flight `bytes_async()` task
    /// (egui 0.36's `DroppedFile` trait made web reads asynchronous, unlike
    /// the eagerly-populated bytes native gets from `file.bytes()`), drained
    /// and routed by `handle_dropped_files` on the next frame.
    #[cfg(target_arch = "wasm32")]
    pub(crate) dropped_files_pending: Arc<Mutex<Vec<DroppedFileRead>>>,

    // ── Recent file paths per operation (native only, last 5) ─────────────
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) recent_encrypt_files: Vec<String>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) recent_decrypt_files: Vec<String>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) recent_privkeys: Vec<String>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) recent_pubkeys: Vec<String>,

    // ── QR code modal ────────────────────────────────────────────────────
    /// When Some, a QR window is open showing the encoded PEM data.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) qr_modal: Option<QrModal>,

    // ── Toast notifications ───────────────────────────────────────────────
    pub(crate) toasts: crate::toast::Toasts,
}

impl PqfileApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let settings = cc.storage.map(Settings::load).unwrap_or_default();
        crate::colors::set_accent_override(
            settings
                .accent_color
                .map(|(r, g, b)| egui::Color32::from_rgb(r, g, b)),
        );
        apply_theme(&cc.egui_ctx, settings.dark_mode);
        cc.egui_ctx.set_zoom_factor(settings.ui_scale);
        let app_icon = image::load_from_memory(include_bytes!("../icon.png"))
            .ok()
            .map(|img| {
                let img = img.into_rgba8();
                let (w, h) = img.dimensions();
                cc.egui_ctx.load_texture(
                    "app-icon",
                    egui::ColorImage::from_rgba_unmultiplied(
                        [w as usize, h as usize],
                        img.as_raw(),
                    ),
                    egui::TextureOptions::LINEAR,
                )
            });
        let mut app = Self {
            pq_only_env: crate::pq_policy::env_override(),
            app_icon,
            ..Default::default()
        };
        app.keygen.algorithm = settings.default_algorithm;
        if let Some(s) = cc.storage {
            #[cfg(not(target_arch = "wasm32"))]
            {
                app.keys.entries = load_keys(s);
                app.recent_encrypt_files = load_recent(s, "recent_enc");
                app.recent_decrypt_files = load_recent(s, "recent_dec");
                app.recent_privkeys = load_recent(s, "recent_priv");
                app.recent_pubkeys = load_recent(s, "recent_pub");
            }
            #[cfg(target_arch = "wasm32")]
            {
                app.keys.wasm_saved_pubkeys = load_wasm_pubkeys(s);
            }
        }
        // Returning users land back where they left off; a brand-new install
        // (no saved keys yet) always starts on Keygen since there's nothing
        // to encrypt/decrypt with until a key pair exists. On the web, a URL
        // hash (e.g. "/#encrypt") wins over both.
        #[cfg(target_arch = "wasm32")]
        let (no_saved_keys, initial_tab_from_hash) = (
            app.keys.wasm_saved_pubkeys.is_empty(),
            web_sys::window()
                .and_then(|w| w.location().hash().ok())
                .and_then(|h| tab_from_hash(&h)),
        );
        #[cfg(not(target_arch = "wasm32"))]
        let (no_saved_keys, initial_tab_from_hash) = (app.keys.entries.is_empty(), None);
        app.tab = initial_tab_from_hash.unwrap_or(if no_saved_keys {
            Tab::Keygen
        } else {
            settings.last_tab
        });
        app.settings = settings;
        app
    }
}
// ── Frame ──────────────────────────────────────────────────────────────────

impl eframe::App for PqfileApp {
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        self.settings.save(storage);
        #[cfg(not(target_arch = "wasm32"))]
        save_keys(&self.keys.entries, storage);
        #[cfg(target_arch = "wasm32")]
        save_wasm_pubkeys(&self.keys.wasm_saved_pubkeys, storage);
        #[cfg(not(target_arch = "wasm32"))]
        {
            save_recent(storage, "recent_enc", &self.recent_encrypt_files);
            save_recent(storage, "recent_dec", &self.recent_decrypt_files);
            save_recent(storage, "recent_priv", &self.recent_privkeys);
            save_recent(storage, "recent_pub", &self.recent_pubkeys);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        #[cfg(target_arch = "wasm32")]
        if !self.loader_hidden {
            crate::hide_loader();
            self.loader_hidden = true;
        }
        if self.poll_files() {
            ctx.request_repaint();
        }
        #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
        if self.settings.auto_check_updates && !self.update_check_auto_fired {
            self.update_check_auto_fired = true;
            self.start_update_check(&ctx);
        }
        #[cfg(target_arch = "wasm32")]
        self.tick_encrypt_wasm(&ctx);
        self.handle_dropped_files(&ctx);
        self.toggle_command_palette(&ctx);

        // Clipboard auto-clear timer.
        if self.settings.clipboard_auto_clear {
            if let Some(t) = self.clipboard.last_used {
                let elapsed = crate::types::current_unix_secs().saturating_sub(t);
                let timeout = self.settings.clipboard_clear_secs as u64;
                if elapsed >= timeout {
                    self.clipboard.plain.zeroize();
                    self.clipboard.cipher.zeroize();
                    self.clipboard.last_used = None;
                    ctx.request_repaint();
                } else {
                    ctx.request_repaint_after(std::time::Duration::from_secs(timeout - elapsed));
                }
            }
        }

        // Drag-over overlay: paint above everything else when files are hovering
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovering {
            let dark = self.settings.dark_mode;
            let accent = c_accent(dark);
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("drop_overlay"),
            ));
            let screen = ctx.viewport_rect();
            painter.rect_filled(screen, 0.0, Color32::from_black_alpha(140));
            painter.rect_stroke(
                screen.shrink(12.0),
                egui::CornerRadius::same(12),
                egui::Stroke::new(2.0, accent),
                egui::StrokeKind::Inside,
            );
            painter.text(
                screen.center(),
                egui::Align2::CENTER_CENTER,
                "Drop file here",
                egui::FontId::proportional(26.0),
                accent,
            );
        }

        let dark = self.settings.dark_mode;
        let chrome = c_chrome(dark);
        let bg = c_bg(dark);

        // ── Title bar ──────────────────────────────────────────────────────
        egui::Panel::top("top_bar")
            .exact_size(46.0)
            .frame(
                egui::Frame::NONE
                    .fill(chrome)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| {
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    if let Some(ref tex) = self.app_icon {
                        let pad = 4.0_f32;
                        let img_sz = 22.0_f32;
                        let side = img_sz + pad * 2.0;
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::hover());
                        ui.painter()
                            .rect_filled(rect, egui::CornerRadius::same(6), c_accent(dark));
                        egui::Image::new(tex)
                            .fit_to_exact_size(egui::vec2(img_sz, img_sz))
                            .paint_at(ui, rect.shrink(pad));
                        ui.add_space(6.0);
                    }
                    ui.label(
                        RichText::new("pqfile - Post-Quantum File Encryption")
                            .size(15.0)
                            .color(c_accent(dark))
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("ℹ  About").size(13.0).color(c_text(dark)),
                                )
                                .fill(c_surface0(dark)),
                            )
                            .clicked()
                        {
                            self.show_about = true;
                        }
                    });
                });
            });

        // ── Footer ─────────────────────────────────────────────────────────
        egui::Panel::bottom("footer")
            .exact_size(26.0)
            .frame(
                egui::Frame::NONE
                    .fill(chrome)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| {
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("v{APP_VERSION}"))
                            .size(11.0)
                            .color(c_overlay(dark)),
                    );
                    ui.label(RichText::new("|").size(11.0).color(c_overlay(dark)));
                    if ui
                        .add(
                            egui::Label::new(
                                RichText::new("Legal").size(11.0).color(c_overlay(dark)),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .clicked()
                    {
                        self.show_legal = true;
                    }
                    ui.label(RichText::new("|").size(11.0).color(c_overlay(dark)));
                    ui.hyperlink_to(
                        RichText::new("Privacy").size(11.0).color(c_overlay(dark)),
                        "https://nappi.work/privacy",
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(
                                "ML-KEM-768 · ML-KEM-1024 · Hybrid · ML-DSA-65 · SLH-DSA · ChaCha20-Poly1305",
                            )
                            .size(11.0)
                            .color(c_overlay(dark)),
                        );
                    });
                });
            });

        // ── Command palette (Ctrl/Cmd+K) ─────────────────────────────────────
        self.show_command_palette(&ctx, dark);

        // ── Toast notifications ──────────────────────────────────────────────
        self.toasts.show(&ctx, dark);

        // ── About modal ────────────────────────────────────────────────────
        if self.show_about {
            self.show_about_window(&ctx, dark);
        }

        // ── Legal modal ────────────────────────────────────────────────────
        if self.show_legal {
            self.show_legal_window(&ctx, dark);
        }

        // ── QR code modal ──────────────────────────────────────────────────
        #[cfg(not(target_arch = "wasm32"))]
        if self.qr_modal.is_some() {
            self.show_qr_window(&ctx, dark);
        }

        // ── Tab help modal ─────────────────────────────────────────────────
        if self.help_modal_open.is_some() {
            self.show_tab_help_window(&ctx, dark);
        }

        // ── Central panel ──────────────────────────────────────────────────
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(bg))
            .show(ui, |ui| {
                // Tab strip
                egui::Frame::NONE
                    .fill(chrome)
                    .inner_margin(Margin::symmetric(14, 7))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            // Primary row: the everyday encrypt/decrypt/key-management path.
                            // Everything else (Sign, Sign & Encrypt, Archive, Shamir, Health
                            // Check, Clipboard) lives one click away under "More Tools" so a
                            // new user isn't faced with 11 equally-weighted tabs on first launch.
                            for tab in crate::types::PRIMARY_TABS {
                                tab_btn(ui, &mut self.tab, tab, tab_label(tab), dark);
                            }
                            crate::widgets::advanced_tabs_menu(ui, &mut self.tab, dark);
                            tab_btn(
                                ui,
                                &mut self.tab,
                                Tab::Settings,
                                tab_label(Tab::Settings),
                                dark,
                            );
                        });
                    });

                egui::ScrollArea::vertical()
                    .auto_shrink([false; 2])
                    .show(ui, |ui| {
                        egui::Frame::NONE
                            .inner_margin(Margin::symmetric(18, 14))
                            .show(ui, |ui| match self.tab {
                                Tab::Keys => self.show_keys(ui, dark),
                                Tab::Keygen => self.show_keygen(ui, dark),
                                Tab::Encrypt => self.show_encrypt(ui, dark),
                                Tab::Decrypt => self.show_decrypt(ui, dark),
                                Tab::Sign => self.show_sign(ui, dark),
                                Tab::Signcrypt => self.show_signcrypt(ui, dark),
                                Tab::SealedSender => self.show_sealed_sender(ui, dark),
                                Tab::Archive => self.show_archive(ui, dark),
                                Tab::Shamir => self.show_shamir(ui, dark),
                                Tab::Inspect => self.show_inspect(ui, dark),
                                Tab::Clipboard => self.show_clipboard_tab(ui, dark),
                                Tab::Settings => self.show_settings(ui, &ctx, dark),
                            });
                    });
            });

        // Kept in sync every frame; only actually persisted when eframe next
        // calls `save()`, so this has no per-frame I/O cost.
        self.settings.last_tab = self.tab;
    }
}

// ── Drag-and-drop ──────────────────────────────────────────────────────────

impl PqfileApp {
    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        // Drain reads that an async `bytes_async()` task (spawned below on a
        // previous frame) finished since we last polled; egui 0.36 made web
        // drops asynchronous, unlike native's eagerly-available `bytes()`.
        #[cfg(target_arch = "wasm32")]
        {
            let finished = std::mem::take(&mut *self.dropped_files_pending.lock().unwrap());
            for (tab, name, data) in finished {
                self.route_drop_for_tab(tab, name, data, None);
            }
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            let name = file
                .path()
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();

            #[cfg(not(target_arch = "wasm32"))]
            {
                let path = file.path().to_path_buf();
                let Ok(data) = file.bytes() else { continue };
                self.route_drop(name, data, Some(path));
            }

            #[cfg(target_arch = "wasm32")]
            {
                let tab = self.tab;
                let pending = self.dropped_files_pending.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Ok(data) = file.bytes_async().await {
                        pending.lock().unwrap().push((tab, name, data));
                    }
                });
            }
        }
    }

    /// Route a dropped file into the correct slot based on the currently
    /// active tab and the file's extension. Pure logic with no egui
    /// dependency; testable directly. Only `handle_dropped_files`'s native
    /// branch calls this outside of tests; wasm32 goes through
    /// `route_drop_for_tab` directly since its read is asynchronous.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn route_drop(
        &mut self,
        name: String,
        data: Vec<u8>,
        path: Option<std::path::PathBuf>,
    ) {
        self.route_drop_for_tab(self.tab, name, data, path);
    }

    /// Same as [`Self::route_drop`], but routes against an explicitly given
    /// tab rather than `self.tab` — needed on wasm, where the read that
    /// produced `data` may have finished a frame or more after the drop, by
    /// which point the user could have switched tabs.
    fn route_drop_for_tab(
        &mut self,
        tab: Tab,
        name: String,
        data: Vec<u8>,
        path: Option<std::path::PathBuf>,
    ) {
        let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let picked = PickedFile {
            name,
            data,
            path,
            error: None,
        };
        match tab {
            Tab::Encrypt => {
                if ext == "pem" {
                    *self.encrypt.pubkey.pending.lock().unwrap() = Some(picked);
                } else {
                    self.encrypt.files.push(MultiFileEntry {
                        name: picked.name,
                        data: picked.data,
                        path: picked.path,
                        status: OpStatus::None,
                    });
                }
            }
            Tab::Decrypt => {
                if ext == "pem" {
                    *self.decrypt.privkey.pending.lock().unwrap() = Some(picked);
                } else {
                    self.decrypt.files.push(MultiFileEntry {
                        name: picked.name,
                        data: picked.data,
                        path: picked.path,
                        status: OpStatus::None,
                    });
                }
            }
            Tab::Sign => {
                if ext == "pem" {
                    *self.sign.sk.pending.lock().unwrap() = Some(picked);
                } else if ext == "sig" {
                    *self.sign.sig_file.pending.lock().unwrap() = Some(picked);
                } else {
                    *self.sign.input_file.pending.lock().unwrap() = Some(picked);
                }
            }
            Tab::Signcrypt => {
                if ext == "pqf" {
                    *self.signcrypt.dec_input.pending.lock().unwrap() = Some(picked);
                } else {
                    *self.signcrypt.input.pending.lock().unwrap() = Some(picked);
                }
            }
            Tab::Archive => {
                if ext == "pqf" {
                    *self.archive.extract_input.pending.lock().unwrap() = Some(picked);
                } else {
                    self.archive.files.push(MultiFileEntry {
                        name: picked.name,
                        data: picked.data,
                        path: picked.path,
                        status: OpStatus::None,
                    });
                }
            }
            Tab::Shamir => {
                if ext == "pem" {
                    self.shamir.shares.push(MultiFileEntry {
                        name: picked.name,
                        data: picked.data,
                        path: picked.path,
                        status: OpStatus::None,
                    });
                }
            }
            Tab::Inspect => {
                *self.doctor.file.pending.lock().unwrap() = Some(picked);
            }
            _ => {}
        }
    }
}

// ── Polling helpers ────────────────────────────────────────────────────────

fn drain_batch_pending(pending: &BatchPending, files: &mut Vec<MultiFileEntry>) -> bool {
    if let Ok(mut g) = pending.try_lock() {
        if let Some(batch) = g.take() {
            files.extend(batch.into_iter().map(|p| MultiFileEntry {
                name: p.name,
                data: p.data,
                path: p.path,
                status: p.error.map(OpStatus::Err).unwrap_or(OpStatus::None),
            }));
            return true;
        }
    }
    false
}

/// Applies a batch job's completed per-file results to `files`. Once the job
/// has finished: toasts and records a summary, pushes every successfully
/// processed source path onto `recent`, clears `job`, and returns
/// `Some(all_succeeded)`. Returns `None` while the job is still running (or
/// when there is none).
#[cfg(not(target_arch = "wasm32"))]
fn drain_batch_job(
    job: &mut Option<crate::types::BatchJobHandle>,
    files: &mut [MultiFileEntry],
    verb: &str,
    toasts: &mut crate::toast::Toasts,
    summary: &mut Option<OpStatus>,
    recent: &mut Vec<String>,
) -> Option<bool> {
    let (results, finished) = match job.as_ref().map(|j| j.try_lock()) {
        Some(Ok(mut g)) => (std::mem::take(&mut g.results), g.finished),
        _ => (Vec::new(), false),
    };
    for (i, status) in results {
        if let Some(e) = files.get_mut(i) {
            e.status = status;
        }
    }
    if !finished {
        return None;
    }
    *job = None;
    let ok = files
        .iter()
        .filter(|e| matches!(e.status, OpStatus::Ok(_)))
        .count();
    let err = files
        .iter()
        .filter(|e| matches!(e.status, OpStatus::Err(_)))
        .count();
    if ok + err > 0 {
        if err == 0 {
            let msg = format!(
                "{ok} file{} {verb} successfully.",
                if ok == 1 { "" } else { "s" }
            );
            toasts.success(msg.clone());
            *summary = Some(OpStatus::Ok(msg));
        } else {
            let msg = format!("{ok} succeeded, {err} failed.");
            toasts.error(msg.clone());
            *summary = Some(OpStatus::Err(msg));
        }
    }
    for e in files.iter() {
        if let (OpStatus::Ok(_), Some(p)) = (&e.status, &e.path) {
            push_recent(recent, p.to_string_lossy().into_owned());
        }
    }
    Some(err == 0 && ok > 0)
}

impl PqfileApp {
    fn promote_staged_pubkey(&mut self) {
        if !self.encrypt.pubkey.loaded() {
            return;
        }
        if let Some(pem) = self.encrypt.pubkey.as_str().map(str::to_owned) {
            if pqfile::cert::is_certificate(&pem) {
                self.add_cert_recipient(&pem);
            } else if let Err(e) = self.encrypt.pubkey.recipient_pem("") {
                self.encrypt.recipient_error = OpStatus::Err(e);
            } else {
                self.encrypt.recipient_error = OpStatus::None;
                if !self.encrypt.recipients.iter().any(|r| r.pem == pem) {
                    let name = std::mem::take(&mut self.encrypt.pubkey.name);
                    let variant_name = pem_variant_name(&pem);
                    self.encrypt.recipients.push(RecipientEntry {
                        name,
                        pem,
                        variant_name,
                    });
                }
            }
        }
        self.encrypt.pubkey.clear();
    }

    /// Resolves a staged certificate PEM against `encrypt_ca_key` and, if it
    /// verifies and permits `ENCRYPT` use, adds its embedded subject key as a
    /// recipient. Failures are surfaced via `encrypt_recipient_error` rather
    /// than silently dropped, mirroring the CLI's `-r <CERT> --ca-key <VK>`.
    fn add_cert_recipient(&mut self, cert_pem: &str) {
        let Some(ca_vk_pem) = self.encrypt.ca_key.as_str() else {
            self.encrypt.recipient_error = OpStatus::Err(
                "This is a certificate; load the CA verifying key above first.".to_owned(),
            );
            return;
        };
        match pqfile::cert::verify_cert(ca_vk_pem, cert_pem, crate::types::current_unix_secs()) {
            Ok(cert) if cert.permits(pqfile::cert::cert_use::ENCRYPT) => {
                if let Err(e) = pqfile::cert::check_cert_not_revoked_pem(
                    ca_vk_pem,
                    self.encrypt.ca_revocations.as_str(),
                    cert_pem,
                ) {
                    self.encrypt.recipient_error = OpStatus::Err(e.to_string());
                    return;
                }
                let pem = cert.subject_pem;
                if !self.encrypt.recipients.iter().any(|r| r.pem == pem) {
                    let variant_name = pem_variant_name(&pem);
                    self.encrypt.recipients.push(RecipientEntry {
                        name: format!("{} (cert)", cert.label),
                        pem,
                        variant_name,
                    });
                }
                self.encrypt.recipient_error = OpStatus::None;
            }
            Ok(cert) => {
                self.encrypt.recipient_error = OpStatus::Err(format!(
                    "Certificate '{}' does not permit encryption use.",
                    cert.label
                ));
            }
            Err(e) => {
                self.encrypt.recipient_error = OpStatus::Err(e.to_string());
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn drain_encrypt_job_results(&mut self) -> bool {
        let e = &mut self.encrypt;
        let Some(all_ok) = drain_batch_job(
            &mut e.job,
            &mut e.files,
            "encrypted",
            &mut self.toasts,
            &mut e.batch_summary,
            &mut self.recent_encrypt_files,
        ) else {
            return false;
        };
        if self.settings.auto_clear && all_ok {
            e.recipients.clear();
            e.files.clear();
            e.passphrase.zeroize();
            e.passphrase_confirm.zeroize();
            e.factor.wipe_secrets();
            e.batch_summary = None;
        }
        true
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn drain_decrypt_job_results(&mut self) -> bool {
        let d = &mut self.decrypt;
        let Some(all_ok) = drain_batch_job(
            &mut d.batch_job,
            &mut d.files,
            "decrypted",
            &mut self.toasts,
            &mut d.batch_summary,
            &mut self.recent_decrypt_files,
        ) else {
            return false;
        };
        // Record the private key used as recent.
        if let Some(ref p) = d.privkey.path {
            push_recent(&mut self.recent_privkeys, p.to_string_lossy().into_owned());
        }
        if self.settings.auto_clear && all_ok {
            d.privkey.clear();
            d.files.clear();
            d.passphrase.zeroize();
            d.v10_passphrase.zeroize();
            d.factor.wipe_secrets();
            d.batch_summary = None;
        }
        true
    }
}

// ── Polling ────────────────────────────────────────────────────────────────

impl PqfileApp {
    pub(crate) fn poll_files(&mut self) -> bool {
        self.encrypt.pubkey.poll();
        self.promote_staged_pubkey();
        self.encrypt.factor.poll();
        self.decrypt.factor.poll();

        // Every other single-file slot, across all tabs.
        #[cfg_attr(not(feature = "stego"), allow(unused_mut))]
        let mut slots: Vec<&mut FileInput> = vec![
            &mut self.encrypt.pubkey,
            &mut self.encrypt.ca_key,
            &mut self.encrypt.ca_revocations,
            &mut self.decrypt.privkey,
            &mut self.decrypt.rekey.privkey,
            &mut self.decrypt.rekey.new_pubkey,
            &mut self.decrypt.rekey.input,
            &mut self.decrypt.add_recipient.privkey,
            &mut self.decrypt.add_recipient.new_pubkey,
            &mut self.decrypt.add_recipient.input,
            &mut self.doctor.file,
            &mut self.sign.sk,
            &mut self.sign.input_file,
            &mut self.sign.vk,
            &mut self.sign.verify_file,
            &mut self.sign.sig_file,
            &mut self.signcrypt.sk,
            &mut self.signcrypt.pubkey,
            &mut self.signcrypt.input,
            &mut self.signcrypt.dec_privkey,
            &mut self.signcrypt.dec_vk,
            &mut self.signcrypt.dec_input,
            &mut self.archive.pubkey,
            &mut self.archive.extract_privkey,
            &mut self.archive.extract_input,
            &mut self.shamir.split_privkey,
            &mut self.key_tools.revoke_pubkey,
            &mut self.cert.issue_ca_key,
            &mut self.cert.issue_subject_key,
            &mut self.cert.verify_ca_vk,
            &mut self.cert.verify_cert,
            &mut self.cert.verify_revocations,
            &mut self.cert.revoke_ca_key,
            &mut self.cert.revoke_cert,
            &mut self.cert.revoke_existing,
            &mut self.sealed.seal_sender_identity_key,
            &mut self.sealed.seal_recipient_identity_pubkey,
            &mut self.sealed.seal_recipient_pubkey,
            &mut self.sealed.seal_input,
            &mut self.sealed.unseal_privkey,
            &mut self.sealed.unseal_identity_key,
            &mut self.sealed.unseal_sender_identity_pubkey,
            &mut self.sealed.unseal_input,
            &mut self.clipboard.pubkey,
            &mut self.clipboard.privkey,
        ];
        #[cfg(feature = "stego")]
        slots.extend([
            &mut self.stego.bury_cover,
            &mut self.stego.bury_payload,
            &mut self.stego.exhume_image,
        ]);
        // A slot whose lock was contended this frame still holds its pick;
        // ask for another frame so it lands promptly.
        let mut singles_pending = false;
        for slot in slots {
            slot.poll();
            singles_pending |= slot
                .pending
                .try_lock()
                .map(|g| g.is_some())
                .unwrap_or(false);
        }

        let mut batch_arrived = false;
        let mut batch_pending = false;
        for (pending, files) in [
            (&self.encrypt.batch_pending, &mut self.encrypt.files),
            (&self.decrypt.batch_pending, &mut self.decrypt.files),
            (&self.archive.batch_pending, &mut self.archive.files),
            (&self.shamir.shares_pending, &mut self.shamir.shares),
        ] {
            batch_arrived |= drain_batch_pending(pending, files);
            batch_pending |= pending.try_lock().map(|g| g.is_some()).unwrap_or(false);
        }

        #[cfg(not(target_arch = "wasm32"))]
        let job_update = self.drain_encrypt_job_results() | self.drain_decrypt_job_results();
        #[cfg(target_arch = "wasm32")]
        let job_update = false;

        #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
        self.fido2_enroll.poll();

        #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
        self.poll_update_check();

        #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
        {
            self.webauthn_enroll.poll();
            self.poll_encrypt_webauthn();
            self.poll_decrypt_webauthn();
        }

        // Drain watchfolder log messages.
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref handle) = self.encrypt.watch_handle {
            while let Ok(msg) = handle.log_rx.try_recv() {
                // Toasted here (not just appended to `watch_log`) since the
                // watcher runs in the background - the user may well be on a
                // different tab than Encrypt's watchfolder panel when a file
                // lands, with no other way to notice the result.
                match msg.level {
                    WatchLogLevel::Ok => self.toasts.success(msg.text.clone()),
                    WatchLogLevel::Err => self.toasts.error(msg.text.clone()),
                    WatchLogLevel::Warn => {}
                }
                self.encrypt.watch_log.push(msg);
                if self.encrypt.watch_log.len() > 200 {
                    self.encrypt.watch_log.drain(..100);
                }
            }
        }

        singles_pending || batch_arrived || batch_pending || job_update
    }
}

// ── About window ───────────────────────────────────────────────────────────

impl PqfileApp {
    fn show_about_window(&mut self, ctx: &egui::Context, dark: bool) {
        let mut close = false;

        egui::Window::new(
            RichText::new("About pqfile")
                .size(14.0)
                .strong()
                .color(c_text(dark)),
        )
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .fixed_size([430.0, 490.0])
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(c_bg(dark))
                .stroke(Stroke::new(2.0, c_subtext(dark)))
                .corner_radius(CornerRadius::same(10)),
        )
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(440.0)
                .auto_shrink([true, true])
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(6.0);
                        if let Some(ref tex) = self.app_icon {
                            let pad = 6.0_f32;
                            let img_sz = 32.0_f32;
                            let total = egui::vec2(img_sz + pad * 2.0, img_sz + pad * 2.0);
                            let (rect, _) = ui.allocate_exact_size(total, egui::Sense::hover());
                            ui.painter().rect_filled(
                                rect,
                                egui::CornerRadius::same(10),
                                c_accent(dark),
                            );
                            egui::Image::new(tex)
                                .fit_to_exact_size(egui::vec2(img_sz, img_sz))
                                .paint_at(ui, rect.shrink(pad));
                        } else {
                            ui.label(RichText::new("🔐").size(40.0));
                        }
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("pqfile")
                                .size(20.0)
                                .strong()
                                .color(c_accent(dark)),
                        );
                        ui.label(
                            RichText::new("Post-Quantum File Encryption")
                                .size(13.0)
                                .color(c_subtext(dark)),
                        );
                        ui.label(
                            RichText::new(format!("Version {APP_VERSION}"))
                                .size(12.0)
                                .color(c_subtext(dark)),
                        );
                    });

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(10.0);

                    ui.label(
                        RichText::new(
                            "Quantum-resistant file encryption for the post-quantum era. \
                                 Encrypt any file with a public key. \
                                 Only the matching private key can decrypt it.",
                        )
                        .size(13.0)
                        .color(c_subtext(dark)),
                    );

                    ui.add_space(14.0);
                    section_label(ui, "CRYPTOGRAPHIC ALGORITHMS", dark);
                    card(ui, c_card(dark), c_surface1(dark), |ui| {
                        kv_row(
                            ui,
                            "Key encapsulation",
                            "ML-KEM-512/768/1024, X25519 Hybrid (FIPS 203)",
                            dark,
                        );
                        kv_row(
                            ui,
                            "Digital signatures",
                            "ML-DSA-65 (FIPS 204), SLH-DSA-SHAKE-192f (FIPS 205)",
                            dark,
                        );
                        kv_row(
                            ui,
                            "Symmetric cipher",
                            "ChaCha20-Poly1305  (RFC 8439)",
                            dark,
                        );
                        kv_row(ui, "Passphrase KDF", "Argon2id  (m=64 MiB, t=3, p=4)", dark);
                        kv_row(ui, "Randomness", "OS CSPRNG  (OsRng)", dark);
                        kv_row(
                            ui,
                            "File format",
                            ".pqf  v2-v11 / multi-recipient v4,v7-v9",
                            dark,
                        );
                    });

                    ui.add_space(10.0);
                    section_label(ui, "SECURITY PROPERTIES", dark);
                    card(ui, c_card(dark), c_surface1(dark), |ui| {
                        bullet(ui, "All operations run locally. No data is uploaded", dark);
                        bullet(ui, "Keys and shared secrets zeroized after use", dark);
                        bullet(ui, "AEAD authentication prevents silent corruption", dark);
                        bullet(ui, "Fresh nonce and KEM encapsulation per file", dark);
                    });

                    ui.add_space(10.0);
                    section_label(ui, "AUTHOR", dark);
                    card(ui, c_card(dark), c_surface1(dark), |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Created by")
                                    .size(12.5)
                                    .color(c_subtext(dark)),
                            );
                            ui.hyperlink_to(
                                RichText::new("dangel34").size(12.5).color(c_accent(dark)),
                                "https://github.com/dangel34",
                            );
                        });
                    });

                    ui.add_space(14.0);
                    ui.separator();
                    ui.add_space(10.0);

                    ui.vertical_centered(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Close").size(13.0).color(c_text(dark)),
                                )
                                .fill(c_surface0(dark))
                                .min_size(Vec2::new(88.0, 30.0)),
                            )
                            .clicked()
                        {
                            close = true;
                        }
                    });
                    ui.add_space(4.0);
                });
        });

        if close {
            self.show_about = false;
        }
    }

    fn show_legal_window(&mut self, ctx: &egui::Context, dark: bool) {
        let mut close = false;

        egui::Window::new(
            RichText::new("Legal Notices")
                .size(14.0)
                .strong()
                .color(c_text(dark)),
        )
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .fixed_size([480.0, 520.0])
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(c_bg(dark))
                .stroke(Stroke::new(2.0, c_subtext(dark)))
                .corner_radius(CornerRadius::same(10)),
        )
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(470.0)
                .auto_shrink([true, true])
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Last updated: June 5, 2026")
                            .size(11.0)
                            .color(c_subtext(dark)),
                    );
                    ui.add_space(10.0);

                    section_label(ui, "WHAT PQFILE IS", dark);
                    ui.label(
                        RichText::new(
                            "pqfile is open-source software for encrypting and decrypting files \
                             using post-quantum cryptographic algorithms. It uses ML-KEM-768 \
                             (NIST FIPS 203) for key encapsulation and ChaCha20-Poly1305 for \
                             authenticated encryption. The browser-based version performs all \
                             cryptographic operations locally in your browser using WebAssembly. \
                             No key material, plaintexts, or ciphertexts are transmitted over \
                             the network.",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(10.0);

                    section_label(ui, "NO WARRANTY", dark);
                    ui.label(
                        RichText::new(
                            "This software is provided \"as is\" without warranty of any kind, \
                             express or implied, including but not limited to warranties of \
                             merchantability, fitness for a particular purpose, or \
                             non-infringement. The author makes no representations regarding \
                             the correctness, completeness, or security of this software.\n\n\
                             This software has not been independently audited by a third-party \
                             cryptographic security firm. Cryptographic software is complex and \
                             may contain defects. You are responsible for evaluating whether \
                             this software is appropriate for your use case.",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(10.0);

                    section_label(ui, "NO LIABILITY", dark);
                    ui.label(
                        RichText::new(
                            "To the maximum extent permitted by applicable law, the author is \
                             not liable for any damages arising from use or inability to use \
                             this software, including but not limited to data loss, unauthorized \
                             access to encrypted or decrypted content, or damages resulting from \
                             cryptographic failures or implementation defects.",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(10.0);

                    section_label(ui, "EXPORT CONTROL", dark);
                    ui.label(
                        RichText::new(
                            "This software contains cryptographic functionality and is subject \
                             to U.S. Export Administration Regulations (EAR), 15 CFR Parts \
                             730-774. By downloading, accessing, using, or redistributing this \
                             software, you represent and warrant that:",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(4.0);
                    card(ui, c_card(dark), c_surface1(dark), |ui| {
                        bullet(
                            ui,
                            "You are not located in, and will not use this software in, any \
                             country or territory subject to U.S. economic sanctions or export \
                             restrictions, including Cuba, Iran, North Korea, and Syria",
                            dark,
                        );
                        bullet(
                            ui,
                            "You are not listed on any U.S. government restricted-party list",
                            dark,
                        );
                        bullet(
                            ui,
                            "Your use of this software does not otherwise violate the EAR or \
                             any applicable export control law",
                            dark,
                        );
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "This software uses only publicly documented, NIST-standardized \
                             cryptographic algorithms (FIPS 203 and a FIPS 197-compatible AEAD \
                             construction) and is published as open-source software under the \
                             MIT License. Its cryptographic functionality has been reported to \
                             the U.S. Bureau of Industry and Security under License Exception \
                             TSU (15 CFR 742.15(b)).",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(10.0);

                    section_label(ui, "SECURITY DISCLOSURES", dark);
                    ui.label(
                        RichText::new(
                            "If you discover a security vulnerability in pqfile, please report \
                             it responsibly. Do not open a public issue. Use the private \
                             security advisory feature on GitHub:",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(2.0);
                    ui.hyperlink_to(
                        RichText::new("Report a vulnerability (GitHub advisory)")
                            .size(12.5)
                            .color(c_accent(dark)),
                        "https://github.com/dangel34/PQ-File-Encryption/security/advisories/new",
                    );
                    ui.add_space(10.0);

                    section_label(ui, "PRIVACY", dark);
                    ui.label(
                        RichText::new(
                            "This site collects no personal information beyond standard server \
                             access logs (IP address, request metadata). See the Privacy Policy \
                             for full details.",
                        )
                        .size(12.5)
                        .color(c_subtext(dark)),
                    );
                    ui.add_space(2.0);
                    ui.hyperlink_to(
                        RichText::new("Privacy Policy")
                            .size(12.5)
                            .color(c_accent(dark)),
                        "https://nappi.work/privacy",
                    );
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);
                    ui.vertical_centered(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Close").size(13.0).color(c_text(dark)),
                                )
                                .fill(c_surface0(dark))
                                .min_size(Vec2::new(88.0, 30.0)),
                            )
                            .clicked()
                        {
                            close = true;
                        }
                    });
                    ui.add_space(4.0);
                });
        });

        if close {
            self.show_legal = false;
        }
    }

    // ── Tab help modal ────────────────────────────────────────────────────────

    pub(crate) fn show_tab_help_window(&mut self, ctx: &egui::Context, dark: bool) {
        let tab = match self.help_modal_open {
            Some(t) => t,
            None => return,
        };

        let (title, body) = tab_help_content(tab);
        let mut close = false;

        egui::Window::new(RichText::new(title).size(14.0).strong().color(c_text(dark)))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([460.0, 460.0])
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .fill(c_bg(dark))
                    .stroke(Stroke::new(2.0, c_subtext(dark)))
                    .corner_radius(CornerRadius::same(10)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(390.0)
                    .auto_shrink([true, true])
                    .show(ui, |ui| {
                        ui.add_space(6.0);
                        for paragraph in body {
                            if paragraph.starts_with("##") {
                                let heading = paragraph.trim_start_matches('#').trim();
                                ui.add_space(6.0);
                                section_label(ui, heading, dark);
                                ui.add_space(2.0);
                            } else {
                                ui.label(
                                    RichText::new(*paragraph).size(13.0).color(c_subtext(dark)),
                                );
                                ui.add_space(4.0);
                            }
                        }
                        ui.add_space(8.0);
                    });

                ui.separator();
                ui.add_space(6.0);
                ui.vertical_centered(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Close").size(13.0).color(c_text(dark)),
                            )
                            .fill(c_surface0(dark))
                            .min_size(Vec2::new(88.0, 30.0)),
                        )
                        .clicked()
                    {
                        close = true;
                    }
                });
                ui.add_space(4.0);
            });

        if close {
            self.help_modal_open = None;
        }
    }
}

fn tab_help_content(tab: Tab) -> (&'static str, &'static [&'static str]) {
    match tab {
        Tab::Keygen => ("Generate Key Pair", &[
            "This tab generates the cryptographic key pair that makes everything in pqfile work. \
             You create a public key that anyone can use to encrypt files for you, and a private \
             key that only you can use to decrypt them.",
            "## WHY POST-QUANTUM?",
            "Traditional encryption algorithms such as RSA and ECDSA rely on mathematical \
             problems that quantum computers will be able to solve efficiently. pqfile uses \
             ML-KEM (NIST FIPS 203), a Key Encapsulation Mechanism standardized specifically \
             to resist quantum attacks. Your keys will remain secure even as quantum hardware \
             matures.",
            "## SECURITY LEVELS",
            "ML-KEM-512 offers a good balance of security and performance for most uses. \
             ML-KEM-768 is the recommended default and matches the security of AES-192. \
             ML-KEM-1024 provides the highest level of assurance. Hybrid X25519 + ML-KEM-768 \
             combines a classical algorithm with the post-quantum one for defense in depth.",
            "## SIGNING KEYS",
            "ML-DSA-65 (FIPS 204) is the default signing algorithm: fast, with 3.3 KB \
             signatures. SLH-DSA-SHAKE-192f (FIPS 205) is a hash-based alternative at the \
             same security category, resting on more conservative assumptions - choose it \
             for very long-lived signatures (archives, releases) if you accept slower \
             signing and 35 KB signatures.",
            "## PROTECTING YOUR PRIVATE KEY",
            "Your private key is the crown jewel. If you lose it, files encrypted to your \
             public key cannot be recovered. If someone obtains it, they can read your files. \
             Using a passphrase encrypts the private key at rest using Argon2id with \
             memory-hard parameters. Hardware-backed keys store the seed in your OS credential \
             store for an additional layer of protection.",
        ]),
        Tab::Encrypt => ("Encrypt Files", &[
            "Encryption transforms a file into ciphertext that only the intended recipient \
             can read. pqfile uses authenticated encryption, so the recipient can verify \
             the file has not been tampered with during transit or storage.",
            "## HOW IT WORKS",
            "You load the recipient's public key (.pem file), choose the file you want to \
             protect, and pqfile produces a .pqf file. The contents are split into chunks, \
             each independently authenticated with ChaCha20-Poly1305, so even a partial file \
             transfer can be verified up to the point of truncation.",
            "## MULTIPLE RECIPIENTS",
            "You can add several public keys to encrypt one file for multiple people at once. \
             A single random session key encrypts the payload. Each recipient's key wraps a \
             copy of that session key. Any one of them can decrypt independently.",
            "## ANONYMOUS MODE",
            "When you use multiple recipients, pqfile automatically uses the v8 anonymous \
             format. This hides which key type each recipient uses and randomizes the order \
             of recipient entries, so an observer cannot tell what kind of keys were used or \
             which slot belongs to which recipient. The exact recipient count is still stored \
             in the clear in v8 - check \"Pad recipient count\" (v9) if hiding the count itself \
             also matters to you; v9 rounds the slot count up to the next power of two with \
             random dummy slots so an observer learns only that bound, not the real count.",
            "## PADDING & STEALTH MODE",
            "The Padding checkbox rounds the ciphertext length to a coarser bucket (at most \
             ~12% overhead) so an observer watching file sizes cannot determine the exact \
             plaintext length. The true size still travels inside the authenticated header; \
             decrypting strips the padding back off automatically, with nothing to configure \
             on the Decrypt tab. Stealth mode (single recipient only) goes further and omits \
             the .pqf magic bytes, version byte, and KEM variant field entirely, so the output \
             is not identifiable as pqfile ciphertext at all. Because there is nothing left on \
             the wire to auto-detect, decrypting a stealth file requires checking \"Stealth \
             mode\" on the Decrypt tab yourself.",
        ]),
        Tab::Decrypt => ("Decrypt / Rekey", &[
            "Decryption recovers the original file from a .pqf ciphertext using your private \
             key. Each chunk is authenticated before any plaintext is written, so you can trust \
             that what you receive is exactly what was encrypted.",
            "## WHAT HAPPENS STEP BY STEP",
            "pqfile reads the file header to find the KEM ciphertext for your key, runs \
             ML-KEM decapsulation to recover the session key, then streams through the payload \
             verifying and decrypting each 64-kilobyte chunk. No plaintext is written until \
             every chunk in the batch passes its authentication check.",
            "## PASSPHRASE-PROTECTED KEYS",
            "If your private key was created with a passphrase, you will be prompted for it. \
             The passphrase is used locally to unlock your private key and is never transmitted \
             anywhere. Hardware-backed keys retrieve the seed from your OS credential store \
             automatically without a passphrase prompt.",
            "## IF DECRYPTION FAILS",
            "A decryption failure almost always means the file was modified or corrupted after \
             encryption, the wrong private key was used, or the file was not a valid .pqf file. \
             pqfile reports the failure immediately rather than producing potentially \
             compromised output.",
            "## REKEY",
            "Rekeying transfers an encrypted file to a new recipient without decrypting the \
             payload. The session key is decapsulated using the old private key and then \
             re-encapsulated for the new recipient. The encrypted content itself is untouched. \
             Only supported for files using the default 64 KiB chunk size.",
            "## STEALTH MODE FILES",
            "If a file was encrypted with Stealth mode (Encrypt tab), it has no .pqf magic \
             bytes or header for pqfile to recognize automatically. Check \"Stealth mode\" \
             above the file list before decrypting; there is nothing in the file itself that \
             reveals this.",
        ]),
        Tab::Inspect => ("Health Check  (File or Key)", &[
            "Inspect runs health checks on a key file (.pem) or encrypted file (.pqf) and \
             shows all header metadata. No decryption key is required.",
            "## KEY HEALTH CHECKS",
            "For key files: passphrase protection, hardware-backed status, expiry with days \
             remaining, revocation sidecar check (desktop), and Argon2 parameter version \
             (enter passphrase to detect pqfile <4.0 legacy p=1 keys).",
            "## FILE CHECKS",
            "For .pqf files: format version, KEM algorithm, original size, compression, \
             header validity, and recipient anonymity grade. The Raw Details section shows \
             the nonce and hex version codes.",
            "## ICONS",
            "✔ = pass, ⚠ = warning (action recommended), ✖ = fail (action required), \
             · = informational or not applicable.",
        ]),
        Tab::Sign => ("Digital Signatures  (ML-DSA-65 / SLH-DSA)", &[
            "Signing lets you prove that a file came from you and has not been modified. \
             pqfile supports two post-quantum signature algorithms: ML-DSA-65 (NIST FIPS 204, \
             the default - fast, 3.3 KB signatures) and SLH-DSA-SHAKE-192f (NIST FIPS 205 - \
             hash-based, resting on more conservative security assumptions; slower signing \
             and 35 KB signatures, suited to long-lived signatures). Both offer the same \
             NIST security category.",
            "## KEY GENERATION",
            "Generate a signing key pair from the Keygen tab (select ML-DSA-65 or \
             SLH-DSA-SHAKE-192f as the algorithm). A signing key pair consists of a private \
             signing key and a public verifying key. Share your verifying key with anyone \
             who needs to confirm your signatures. When signing or verifying, the algorithm \
             is detected from the key automatically.",
            "## SIGNING A FILE",
            "Signing produces a small detached .sig file alongside the original. The signature \
             covers the entire file content. If even one byte changes after signing, \
             verification will fail.",
            "## VERIFYING A SIGNATURE",
            "To verify, you need the original file, the .sig file, and the sender's verifying \
             key. Successful verification means the file is exactly as the signer created it \
             and the signature was produced by the holder of the corresponding private key.",
            "## SIGNATURES VS ENCRYPTION",
            "Signing proves authenticity and integrity but does not hide the contents. \
             Encryption hides the contents but by itself does not prove who created them. \
             Use the Signcrypt tab if you need both properties at once.",
        ]),
        Tab::Signcrypt => ("Sign & Encrypt  (Signcrypt)", &[
            "Signcrypt combines signing and encryption into a single operation. The sender's \
             signature is placed inside the encrypted payload, so it is protected by the same \
             authentication as the file contents.",
            "## WHY NOT SIGN THEN ENCRYPT SEPARATELY?",
            "If you sign a file and then encrypt it, a recipient could theoretically strip the \
             outer signature and re-encrypt with a different key, making it appear the content \
             came from someone else. With signcrypt, the signature lives inside the AEAD \
             ciphertext and cannot be removed or substituted without breaking authentication.",
            "## HOW TO SIGNDECRYPT",
            "The recipient uses their private decryption key and your verifying key together. \
             pqfile decrypts the file and then confirms the signature before reporting success. \
             If the signature does not match, the operation fails even if decryption succeeds.",
            "## A NOTE ON OUTPUT",
            "In this application, signdecrypt buffers the decrypted plaintext in memory and \
             only writes it to disk after the signature check succeeds - nothing unverified \
             ever reaches your filesystem. (If you call pqfile's signdecrypt directly from \
             your own code with a streaming writer such as a file handle or socket, the \
             library writes as it decrypts, so that caller is responsible for treating the \
             output as unverified until the call returns successfully.)",
        ]),
        Tab::SealedSender => ("Sealed Sender", &[
            "Sealed sender proves who sent a file to the specific recipient, without leaving \
             behind proof a third party could ever check. It uses a separate X25519 identity \
             key pair from your ML-KEM encryption key and any ML-DSA/SLH-DSA signing key.",
            "## HOW IT DIFFERS FROM SIGN & ENCRYPT",
            "Signcrypt embeds a real digital signature: anyone who later obtains your \
             verifying key can prove mathematically that you signed the file, even the \
             recipient showing it to someone else. Sealed sender instead derives an \
             authentication tag from a Diffie-Hellman exchange between your identity key and \
             the recipient's identity key. The recipient can confirm it really came from you, \
             but so could they have forged the exact same tag themselves - so it proves \
             nothing to anyone else. Use sealed sender when the existence of a communication \
             relationship is itself sensitive.",
            "## GENERATING AN IDENTITY KEY",
            "Identity keys are separate from your encryption and signing keys and exist only \
             for this feature. Generate one per counterparty relationship or reuse one across \
             many, whichever suits your threat model, and share the public half with anyone \
             who should be able to seal files to you or verify files you seal.",
            "## SEALING AND UNSEALING",
            "Sealing needs your identity private key, the recipient's identity public key, and \
             the recipient's normal encryption public key. Unsealing needs your decryption \
             private key, your own identity private key, and the sender's identity public key. \
             No plaintext is released until the authentication tag verifies.",
        ]),
        Tab::Archive => ("Encrypted Archive  (PQFA)", &[
            "The archive format packs multiple files into a single .pqf container. All files \
             are authenticated together, so the recipient can be confident that the entire \
             collection is intact and unmodified.",
            "## CREATING AN ARCHIVE",
            "Select the recipient's public key, add the files you want to include, and pqfile \
             bundles them into a single encrypted stream. The archive preserves file names, \
             sizes, and modification times.",
            "## EXTRACTING AN ARCHIVE",
            "Use the private key matching the public key that was used to encrypt. pqfile \
             authenticates every chunk before writing any file to disk, so an extraction will \
             either succeed completely or fail before producing output.",
            "## PATH SAFETY",
            "The extractor checks every file path in the archive against the output directory. \
             Paths containing traversal components such as .. are rejected before any files are \
             written, preventing a crafted archive from writing outside the intended location.",
        ]),
        Tab::Keys => ("Key Management", &[
            "The Keys panel gives you a quick overview of the key pairs you work with \
             regularly. You can store references to key files so you do not have to locate \
             them each time you encrypt or decrypt.",
            "## KEY FINGERPRINTS",
            "Each public key has a SHA3-256 fingerprint displayed in a short colon-separated \
             hex format. Fingerprints are a convenient way to confirm you are using the right \
             key without reading the full PEM data. Share your fingerprint alongside your \
             public key so recipients can verify they have the authentic version.",
            "## ORGANIZING KEYS",
            "You can label and store key pairs in the panel for easy recall. Clicking a stored \
             key pre-loads it into the Encrypt or Decrypt tab, saving time when working with \
             the same key frequently.",
            "## CERTIFICATES",
            "The Issue / Verify Certificate panel lets a CA signing key attest to a subject \
             public or verifying key's label, validity window, and permitted uses (encrypt \
             and/or sign). Issuing writes a certificate file; verifying checks the CA's \
             signature and validity window and shows the decoded contents. A certificate can \
             be used in place of a raw key wherever pqfile accepts a recipient or verifying \
             key - including the Encrypt tab's recipient list - as long as the matching CA \
             verifying key is also supplied. Certificates do not chain and have no revocation \
             mechanism beyond their validity window.",
            "## STEGANOGRAPHIC KEY BACKUP",
            "The Steganographic Key Backup panel hides a file (typically a passphrase-encrypted \
             private key) inside the pixel data of a cover image using Bury, and recovers it \
             with Exhume. Both take a passphrase, and the passphrase keys detection itself: \
             everything embedded after a random salt is encrypted with a key derived from the \
             passphrase (Argon2id + BLAKE3), so nothing in the image - no magic bytes, no \
             length, no checksum - reveals that a payload is present, and running Exhume with \
             the wrong passphrase looks exactly like running it on a plain photo. Output is \
             always a lossless PNG, since LSB embedding cannot survive a JPEG re-encode.",
            "This is still not a steganalysis-hardened scheme: a statistical analysis of the \
             image's least-significant-bit noise can flag that *something* is embedded, even \
             though it cannot confirm or recover *what*. Treat it as a way to hide a backup in \
             plain sight, keep the payload itself encrypted, and remember that a lost \
             passphrase makes the hidden file unrecoverable.",
        ]),
        Tab::Shamir => ("Split Key  (Shamir, M-of-N)", &[
            "Shamir's Secret Sharing lets you split a private key into N shares such that \
             any M of them can reconstruct the original key, but fewer than M reveal \
             nothing. This is useful for secure key backup, team key custody, and \
             organizational access controls.",
            "## A PRACTICAL EXAMPLE",
            "A team of five people might split a key with a threshold of three. Three members \
             must cooperate to reconstruct the key and perform a decryption. No single person \
             or pair can act alone. Shares can be stored in separate locations for resilience \
             against physical loss.",
            "## SECURITY PROPERTIES",
            "The splitting uses GF(256) polynomial interpolation over each byte of the seed. \
             Any set of shares smaller than the threshold is computationally equivalent to \
             having no information about the original key. Shares include a fingerprint to \
             detect mixing of shares from different keys.",
            "## RECONSTRUCTION",
            "Provide at least the threshold number of share files. pqfile verifies that all \
             shares belong to the same key before reconstructing, and checks the derived public \
             key fingerprint against the stored value. The result is an unencrypted private key \
             that you can then protect with a passphrase if needed.",
        ]),
        Tab::Clipboard => ("Clipboard", &[
            "The Clipboard tab lets you encrypt or decrypt small pieces of text without \
             writing any file to disk. This is useful for sharing secrets via messaging \
             apps, email, or other text channels.",
            "## ENCRYPT TEXT",
            "Load a recipient public key, type or paste your plaintext, then click \
             Encrypt & Copy. The ciphertext is copied to your clipboard and shown in the \
             decrypt area so you can verify it immediately.",
            "## DECRYPT TEXT",
            "Paste a PEM ciphertext block, load your private key, and click Decrypt. \
             The recovered plaintext appears in the encrypt area.",
            "## AUTO-CLEAR",
            "An optional timer zeroizes both text areas after a configurable period of \
             inactivity. Configure it in Settings -> Clipboard.",
        ]),
        Tab::Settings => ("Settings", &[
            "Settings let you configure how pqfile behaves across sessions. Preferences are \
             saved automatically and restored the next time you open the application.",
            "## OUTPUT DIRECTORY",
            "The default output directory is where generated keys, encrypted files, and \
             signatures are saved. Setting this once avoids having to navigate to the same \
             folder repeatedly.",
            "## CONFIRM BEFORE OVERWRITING",
            "When enabled, pqfile will not overwrite existing key files during key generation. \
             This prevents accidental replacement of keys that are already in use.",
            "## THEME",
            "Choose between light and dark themes. The theme preference is stored locally and \
             applies immediately.",
        ]),
    }
}

// ── Key list persistence ───────────────────────────────────────────────────

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn save_keys(keys: &[KeyEntry], storage: &mut dyn eframe::Storage) {
    storage.set_string("keys.count", keys.len().to_string());
    for (i, k) in keys.iter().enumerate() {
        storage.set_string(&format!("keys.{i}.label"), k.label.clone());
        storage.set_string(
            &format!("keys.{i}.pubkey"),
            k.pubkey_path.to_string_lossy().into_owned(),
        );
        storage.set_string(
            &format!("keys.{i}.privkey"),
            k.privkey_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        storage.set_string(&format!("keys.{i}.fp"), k.fingerprint.clone());
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn load_keys(storage: &dyn eframe::Storage) -> Vec<KeyEntry> {
    let count: usize = storage
        .get_string("keys.count")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let label = storage
            .get_string(&format!("keys.{i}.label"))
            .unwrap_or_default();
        let pubkey_str = storage
            .get_string(&format!("keys.{i}.pubkey"))
            .unwrap_or_default();
        let privkey_str = storage
            .get_string(&format!("keys.{i}.privkey"))
            .unwrap_or_default();
        let fingerprint = storage
            .get_string(&format!("keys.{i}.fp"))
            .unwrap_or_default();
        if pubkey_str.is_empty() {
            continue;
        }
        let pubkey_path = std::path::PathBuf::from(&pubkey_str);
        let privkey_path = if privkey_str.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(&privkey_str))
        };
        out.push(KeyEntry {
            label,
            pubkey_path,
            privkey_path,
            fingerprint,
        });
    }
    out
}

// ── WASM public key persistence ────────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
pub(crate) fn save_wasm_pubkeys(keys: &[(String, String)], storage: &mut dyn eframe::Storage) {
    let n = keys.len().min(50);
    storage.set_string("wpk_count", n.to_string());
    for (i, (label, pem)) in keys.iter().take(50).enumerate() {
        storage.set_string(&format!("wpk_{i}_label"), label.clone());
        storage.set_string(&format!("wpk_{i}_pem"), pem.clone());
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn load_wasm_pubkeys(storage: &dyn eframe::Storage) -> Vec<(String, String)> {
    let count: usize = storage
        .get_string("wpk_count")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .min(50);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let label = storage
            .get_string(&format!("wpk_{i}_label"))
            .unwrap_or_default();
        let pem = storage
            .get_string(&format!("wpk_{i}_pem"))
            .unwrap_or_default();
        if !pem.is_empty() {
            out.push((label, pem));
        }
    }
    out
}

// ── QR code helpers ────────────────────────────────────────────────────────

impl PqfileApp {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn open_qr(&mut self, ctx: &egui::Context, title: String, data: &str) {
        use image::Rgba;
        use qrcode::QrCode;

        let code = match QrCode::new(data.as_bytes()) {
            Ok(c) => c,
            Err(_) => return,
        };
        let qr_img = code
            .render::<Rgba<u8>>()
            .dark_color(Rgba([0, 0, 0, 255]))
            .light_color(Rgba([255, 255, 255, 255]))
            .min_dimensions(200, 200)
            .max_dimensions(360, 360)
            .build();
        let (w, h) = (qr_img.width() as usize, qr_img.height() as usize);
        let pixels: Vec<u8> = qr_img.into_raw();
        let color_image = egui::ColorImage::from_rgba_unmultiplied([w, h], &pixels);
        let texture = ctx.load_texture("qr_code", color_image, egui::TextureOptions::NEAREST);
        self.qr_modal = Some(QrModal {
            title,
            texture,
            data: data.to_owned(),
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn show_qr_window(&mut self, ctx: &egui::Context, dark: bool) {
        use crate::colors::{c_bg, c_subtext, c_surface0, c_text};
        use eframe::egui::{CornerRadius, Stroke, Vec2};

        let modal = match self.qr_modal.take() {
            Some(m) => m,
            None => return,
        };
        let mut keep_open = true;

        egui::Window::new(
            RichText::new(&modal.title)
                .size(14.0)
                .strong()
                .color(c_text(dark)),
        )
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(c_bg(dark))
                .stroke(Stroke::new(2.0, c_subtext(dark)))
                .corner_radius(CornerRadius::same(10)),
        )
        .show(ctx, |ui| {
            ui.add_space(6.0);
            ui.vertical_centered(|ui| {
                let sz = modal.texture.resolution_vec2();
                let (img_rect, _) = ui.allocate_exact_size(sz, egui::Sense::hover());
                egui::Image::new(&modal.texture)
                    .fit_to_exact_size(sz)
                    .paint_at(ui, img_rect);
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "Scan to load this key on another device, \
                         or copy it to paste directly.",
                    )
                    .size(12.0)
                    .color(c_subtext(dark)),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("⎘  Copy").size(13.0).color(c_text(dark)),
                            )
                            .fill(c_surface0(dark))
                            .min_size(Vec2::new(80.0, 28.0)),
                        )
                        .on_hover_text("Copy to clipboard again")
                        .clicked()
                    {
                        ui.ctx().copy_text(modal.data.clone());
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Close").size(13.0).color(c_text(dark)),
                            )
                            .fill(c_surface0(dark))
                            .min_size(Vec2::new(80.0, 28.0)),
                        )
                        .clicked()
                    {
                        keep_open = false;
                    }
                });
                ui.add_space(4.0);
            });
        });

        if keep_open {
            self.qr_modal = Some(modal);
        }
    }
}

// ── Watchfolder helpers ────────────────────────────────────────────────────

#[cfg(not(target_arch = "wasm32"))]
impl PqfileApp {
    /// Start watching `dir`, encrypting new files for the current encrypt recipients.
    pub(crate) fn start_watch(&mut self, ctx: &egui::Context) {
        use notify::{recommended_watcher, EventKind, RecursiveMode, Watcher};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::sync::Arc;
        use std::time::Duration;

        let dir = self.encrypt.watch_dir.clone();
        if dir.is_empty() {
            return;
        }
        let pub_pems: Vec<String> = self
            .encrypt
            .recipients
            .iter()
            .map(|r| r.pem.clone())
            .collect();
        if pub_pems.is_empty() {
            return;
        }
        let output_dir = if self.settings.output_dir.is_empty() {
            dir.clone()
        } else {
            self.settings.output_dir.clone()
        };
        let confirm = self.settings.confirm_overwrite;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let stop_clone = Arc::clone(&stop_flag);
        let ctx = ctx.clone();

        std::thread::spawn(move || {
            let (ev_tx, ev_rx) = mpsc::channel();
            let mut watcher =
                match recommended_watcher(move |res: notify::Result<notify::Event>| {
                    if let Ok(ev) = res {
                        let _ = ev_tx.send(ev);
                    }
                }) {
                    Ok(w) => w,
                    Err(_) => return,
                };
            if watcher
                .watch(std::path::Path::new(&dir), RecursiveMode::NonRecursive)
                .is_err()
            {
                return;
            }

            while !stop_clone.load(Ordering::Relaxed) {
                match ev_rx.recv_timeout(Duration::from_millis(300)) {
                    Ok(ev) => {
                        if matches!(ev.kind, EventKind::Create(_)) {
                            for path in ev.paths {
                                // Skip already-encrypted files and dotfiles.
                                let ext = path
                                    .extension()
                                    .map(|e| e.to_ascii_lowercase().to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                if ext == "pqf"
                                    || path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .map(|n| n.starts_with('.'))
                                        .unwrap_or(false)
                                {
                                    continue;
                                }
                                if let Ok(data) = std::fs::read(&path) {
                                    let name = path
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default();
                                    let out_name = format!("{name}.pqf");
                                    let out_path =
                                        std::path::PathBuf::from(&output_dir).join(&out_name);
                                    let original_size = data.len() as u64;
                                    use pqfile::encrypt;
                                    use pqfile::format::adaptive_chunk_size;
                                    let chunk_size = adaptive_chunk_size(original_size);
                                    let result = if pub_pems.len() == 1 {
                                        let mut r = std::io::Cursor::new(&data);
                                        let mut out = Vec::new();
                                        encrypt::encrypt_stream(
                                            &pub_pems[0],
                                            original_size,
                                            chunk_size,
                                            &mut r,
                                            &mut out,
                                        )
                                        .map(|_| out)
                                    } else {
                                        let pem_refs: Vec<&str> =
                                            pub_pems.iter().map(|s| s.as_str()).collect();
                                        let mut r = std::io::Cursor::new(&data);
                                        let mut out = Vec::new();
                                        encrypt::encrypt_stream_multi_anon(
                                            &pem_refs,
                                            original_size,
                                            &mut r,
                                            &mut out,
                                        )
                                        .map(|_| out)
                                    };
                                    let msg = match result {
                                        Ok(ct) => {
                                            if !confirm || !out_path.exists() {
                                                match pqfile::atomic_output::write_atomic(
                                                    &out_path, &ct,
                                                ) {
                                                    Ok(()) => WatchLogEntry {
                                                        level: WatchLogLevel::Ok,
                                                        text: out_name,
                                                    },
                                                    Err(e) => WatchLogEntry {
                                                        level: WatchLogLevel::Err,
                                                        text: format!("{name}: {e}"),
                                                    },
                                                }
                                            } else {
                                                WatchLogEntry {
                                                    level: WatchLogLevel::Warn,
                                                    text: format!("skipped {name} (output exists)"),
                                                }
                                            }
                                        }
                                        Err(e) => WatchLogEntry {
                                            level: WatchLogLevel::Err,
                                            text: format!("{name}: {e}"),
                                        },
                                    };
                                    let _ = tx.send(msg);
                                    ctx.request_repaint();
                                }
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(_) => break,
                }
            }
        });

        self.encrypt.watch_handle = Some(WatchHandle {
            log_rx: rx,
            stop_flag,
        });
        self.encrypt.watch_active = true;
        self.encrypt.watch_log.clear();
    }

    pub(crate) fn stop_watch(&mut self) {
        if let Some(ref handle) = self.encrypt.watch_handle {
            handle
                .stop_flag
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.encrypt.watch_handle = None;
        self.encrypt.watch_active = false;
    }
}

// ── Recent file persistence ────────────────────────────────────────────────

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn save_recent(storage: &mut dyn eframe::Storage, key: &str, list: &[String]) {
    storage.set_string(&format!("{key}.len"), list.len().to_string());
    for (i, s) in list.iter().enumerate() {
        storage.set_string(&format!("{key}.{i}"), s.clone());
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn load_recent(storage: &dyn eframe::Storage, key: &str) -> Vec<String> {
    let n: usize = storage
        .get_string(&format!("{key}.len"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .min(10);
    (0..n)
        .filter_map(|i| storage.get_string(&format!("{key}.{i}")))
        .filter(|s| !s.is_empty())
        .collect()
}

/// Push a file path to the front of a recent list (dedup + cap at 5).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn push_recent(list: &mut Vec<String>, path: String) {
    list.retain(|p| p != &path);
    list.insert(0, path);
    list.truncate(5);
}

// ── URL hash tab routing (WASM) ────────────────────────────────────────────

/// Map a URL fragment (e.g. `"#encrypt"`) to a `Tab` variant for deep-linking.
#[cfg(target_arch = "wasm32")]
fn tab_from_hash(hash: &str) -> Option<Tab> {
    crate::types::tab_from_key(hash.trim_start_matches('#').to_lowercase().as_str())
}
