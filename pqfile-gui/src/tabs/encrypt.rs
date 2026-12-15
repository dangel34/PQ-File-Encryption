use crate::app::PqfileApp;
use crate::colors::{
    c_accent, c_card, c_chrome, c_green, c_overlay, c_red, c_subtext, c_surface0, c_surface1,
    c_text, c_yellow,
};
use crate::tabs::second_factor::SecondFactorInputs;
use crate::types::{EncryptMode, OpStatus, Tab};
#[cfg(not(target_arch = "wasm32"))]
use crate::widgets::pick_folder_files;
use crate::widgets::{
    card, file_row, pick_file, pick_files, save_result_with_fec, scrollable_list, section_label,
    show_status, tab_heading_help,
};
use eframe::egui::{self, Color32, RichText, Stroke, Vec2};
use pqfile::padding::PadmeReader;
use pqfile::{encrypt, format::adaptive_chunk_size};
use std::io::{Cursor, Read};
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

enum ListAction {
    None,
    Remove(usize),
    ClearAll,
}

/// What to encrypt each file to, resolved once per batch (not once per file):
/// either the public-key recipient list, or a v10 passphrase with an optional
/// second factor (see [`SecondFactorInputs`] for why hardware factors are not
/// derived yet at this point).
enum EncryptTarget {
    PublicKeys(Vec<String>),
    Passphrase {
        passphrase: Zeroizing<String>,
        factors: SecondFactorInputs,
    },
}

/// Encrypt tab state (including the native-only watchfolder panel).
pub(crate) struct EncryptState {
    /// Staging slot: files/drops land here, then poll_files promotes to `recipients`.
    pub(crate) pubkey: crate::types::FileInput,
    pub(crate) recipients: Vec<crate::types::RecipientEntry>,
    /// CA verifying key, consulted only when a staged recipient PEM turns out to be a
    /// certificate (produced by the Keys tab's Issue Certificate panel or the CLI's
    /// `issue-cert`). Unused otherwise.
    pub(crate) ca_key: crate::types::FileInput,
    /// CA-signed revocation list, consulted alongside `ca_key` when set.
    /// Optional: a staged certificate is accepted even without a matching entry.
    pub(crate) ca_revocations: crate::types::FileInput,
    /// Surfaces certificate resolution failures (missing/wrong CA key, expired
    /// certificate, wrong allowed-use) from `promote_staged_pubkey`, distinct from any
    /// per-file encrypt status.
    pub(crate) recipient_error: crate::types::OpStatus,
    pub(crate) files: Vec<crate::types::MultiFileEntry>,
    pub(crate) batch_pending: crate::types::BatchPending,
    /// Public-key recipients, or a v10 passphrase-only file with no key pair.
    pub(crate) mode: EncryptMode,
    pub(crate) passphrase: zeroize::Zeroizing<String>,
    pub(crate) passphrase_confirm: zeroize::Zeroizing<String>,
    pub(crate) passphrase_visible: bool,
    /// Which v10 second factor (if any) accompanies the passphrase.
    pub(crate) factor: crate::tabs::second_factor::SecondFactorState,
    /// Outstanding async PRF derivation for an in-progress encrypt batch; its
    /// presence (independent of `wasm_queue`) is what puts the tab in the
    /// "waiting for passkey" state before the queue starts.
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn_derive_pending: Option<crate::types::WebAuthnPending<Zeroizing<[u8; 32]>>>,
    /// Passphrase to resume encrypting with once `webauthn_derive_pending`
    /// resolves; `EncryptTarget::Passphrase` was already destructured by the
    /// time the async call was kicked off, so this isn't otherwise recoverable.
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn_resume: Option<zeroize::Zeroizing<String>>,
    /// Pad recipient count to the next power of two with random dummy slots (v9 format).
    pub(crate) pad_recipients: bool,
    /// Pad plaintext length to a Padmé bucket before encrypting (hides exact file size).
    pub(crate) pad: bool,
    /// Omit the .pqf magic, version byte, and KEM variant field entirely (single recipient only).
    pub(crate) stealth: bool,
    /// Write a Reed-Solomon forward-error-correction sidecar alongside the
    /// output, protecting against cold-storage bit rot (not tampering, which
    /// AEAD authentication already covers).
    #[cfg(feature = "fec")]
    pub(crate) fec: bool,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) compress: bool,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) compress_level: i32,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) job: Option<crate::types::BatchJobHandle>,
    // WASM frame-by-frame encrypt queue (replaces the background thread).
    #[cfg(target_arch = "wasm32")]
    pub(crate) wasm_queue: Vec<(usize, String, Vec<u8>)>,
    #[cfg(target_arch = "wasm32")]
    pub(crate) wasm_target: Option<ResolvedEncryptTarget>,
    #[cfg(target_arch = "wasm32")]
    pub(crate) wasm_done: usize,
    #[cfg(target_arch = "wasm32")]
    pub(crate) wasm_total: usize,
    pub(crate) batch_summary: Option<crate::types::OpStatus>,
    // Watchfolder (native only).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) watch_dir: String,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) watch_active: bool,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) watch_handle: Option<crate::app::WatchHandle>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) watch_log: Vec<crate::types::WatchLogEntry>,
}

impl Default for EncryptState {
    fn default() -> Self {
        Self {
            pubkey: Default::default(),
            recipients: Vec::new(),
            ca_key: Default::default(),
            ca_revocations: Default::default(),
            recipient_error: crate::types::OpStatus::None,
            files: Vec::new(),
            batch_pending: Default::default(),
            mode: EncryptMode::default(),
            passphrase: Default::default(),
            passphrase_confirm: Default::default(),
            passphrase_visible: false,
            factor: Default::default(),
            #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
            webauthn_derive_pending: None,
            #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
            webauthn_resume: None,
            pad_recipients: false,
            pad: false,
            stealth: false,
            #[cfg(feature = "fec")]
            fec: false,
            #[cfg(not(target_arch = "wasm32"))]
            compress: false,
            #[cfg(not(target_arch = "wasm32"))]
            compress_level: 3,
            #[cfg(not(target_arch = "wasm32"))]
            job: None,
            #[cfg(target_arch = "wasm32")]
            wasm_queue: Vec::new(),
            #[cfg(target_arch = "wasm32")]
            wasm_target: None,
            #[cfg(target_arch = "wasm32")]
            wasm_done: 0,
            #[cfg(target_arch = "wasm32")]
            wasm_total: 0,
            batch_summary: None,
            #[cfg(not(target_arch = "wasm32"))]
            watch_dir: String::new(),
            #[cfg(not(target_arch = "wasm32"))]
            watch_active: false,
            #[cfg(not(target_arch = "wasm32"))]
            watch_handle: None,
            #[cfg(not(target_arch = "wasm32"))]
            watch_log: Vec::new(),
        }
    }
}

impl PqfileApp {
    // `ctx` only feeds the native worker thread and the web passkey prompt.
    #[cfg_attr(
        all(target_arch = "wasm32", not(feature = "webauthn-prf")),
        allow(unused_variables)
    )]
    pub(crate) fn handle_encrypt_all(&mut self, ctx: &egui::Context) {
        let target = match self.build_encrypt_target() {
            Ok(t) => t,
            Err(msg) => {
                self.encrypt.batch_summary = Some(OpStatus::Err(msg));
                return;
            }
        };
        // The batch holds its own copies now; don't leave the secrets sitting
        // in the text fields, whatever the outcome.
        if matches!(target, EncryptTarget::Passphrase { .. }) {
            self.encrypt.passphrase.zeroize();
            self.encrypt.passphrase_confirm.zeroize();
            self.encrypt.factor.zeroize_pin();
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            self.start_encrypt_job(ctx, target);
        }

        #[cfg(target_arch = "wasm32")]
        {
            match target {
                #[cfg(feature = "webauthn-prf")]
                EncryptTarget::Passphrase {
                    passphrase,
                    factors:
                        SecondFactorInputs {
                            webauthn: Some(enrollment),
                            ..
                        },
                } => {
                    // WebAuthn PRF derivation is an async browser prompt, so
                    // it can't resolve synchronously the way every other
                    // second factor does. Kick it off and stop here - the
                    // queue starts once poll_encrypt_webauthn sees the result
                    // next frame (or a few frames later, once the user
                    // completes the passkey ceremony).
                    self.encrypt.webauthn_resume = Some(passphrase);
                    let pending: crate::types::WebAuthnPending<Zeroizing<[u8; 32]>> =
                        std::sync::Arc::new(std::sync::Mutex::new(None));
                    self.encrypt.webauthn_derive_pending = Some(std::sync::Arc::clone(&pending));
                    let ctx = ctx.clone();
                    wasm_bindgen_futures::spawn_local(async move {
                        let result = crate::webauthn::derive_secret(&enrollment).await;
                        *pending.lock().unwrap() = Some(result);
                        ctx.request_repaint();
                    });
                }
                other => match resolve_encrypt_target(other) {
                    Ok(resolved) => self.run_encrypt_wasm(resolved),
                    Err(msg) => self.encrypt.batch_summary = Some(OpStatus::Err(msg)),
                },
            }
        }
    }

    /// Called once per frame: drains an outstanding WebAuthn PRF derivation
    /// kicked off by `handle_encrypt_all` and, once it resolves, starts the
    /// encrypt queue that was deferred waiting for it.
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) fn poll_encrypt_webauthn(&mut self) {
        let Some(pending) = &self.encrypt.webauthn_derive_pending else {
            return;
        };
        let Some(result) = pending.lock().unwrap().take() else {
            return;
        };
        self.encrypt.webauthn_derive_pending = None;
        let passphrase = self.encrypt.webauthn_resume.take();
        match result {
            Ok(secret) => {
                let Some(passphrase) = passphrase else {
                    self.encrypt.batch_summary =
                        Some(OpStatus::Err("Encryption state was lost.".to_owned()));
                    return;
                };
                self.run_encrypt_wasm(ResolvedEncryptTarget::Passphrase {
                    passphrase,
                    keyfile: None,
                    fido2_secret: None,
                    webauthn_secret: Some(secret),
                });
            }
            Err(msg) => self.encrypt.batch_summary = Some(OpStatus::Err(msg)),
        }
    }

    /// Validates the current mode's inputs and builds the `EncryptTarget` for
    /// the batch, without touching any hardware or file I/O beyond what's
    /// already loaded in memory (FIDO2 derivation happens later, per-batch,
    /// on the worker thread).
    fn build_encrypt_target(&self) -> Result<EncryptTarget, String> {
        match self.encrypt.mode {
            EncryptMode::PublicKey => {
                if self.encrypt.recipients.is_empty() {
                    return Err("Add at least one recipient.".to_owned());
                }
                Ok(EncryptTarget::PublicKeys(
                    self.encrypt
                        .recipients
                        .iter()
                        .map(|r| r.pem.clone())
                        .collect(),
                ))
            }
            EncryptMode::Passphrase => {
                if self.encrypt.passphrase.is_empty() {
                    return Err("Enter a passphrase.".to_owned());
                }
                if *self.encrypt.passphrase != *self.encrypt.passphrase_confirm {
                    return Err("Passphrases do not match.".to_owned());
                }
                Ok(EncryptTarget::Passphrase {
                    passphrase: self.encrypt.passphrase.clone(),
                    factors: self.encrypt.factor.inputs(true)?,
                })
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn start_encrypt_job(&mut self, ctx: &egui::Context, target: EncryptTarget) {
        use std::sync::Mutex;

        let confirm = self.settings.confirm_overwrite;
        let compress = self.encrypt.compress;
        let compress_level = self.encrypt.compress_level;
        let pad_recipients = self.encrypt.pad_recipients;
        let pad = self.encrypt.pad;
        let stealth = self.encrypt.stealth;
        #[cfg(feature = "fec")]
        let fec = self.encrypt.fec;
        #[cfg(not(feature = "fec"))]
        let fec = false;
        #[cfg(feature = "audit")]
        let audit_settings = (
            self.settings.audit_log_path.clone(),
            self.settings.audit_key_path.clone(),
            self.settings.audit_recipient_path.clone(),
            self.audit_key_passphrase.clone(),
        );
        let output_dir: Option<PathBuf> = if self.settings.output_dir.is_empty() {
            None
        } else {
            Some(PathBuf::from(&self.settings.output_dir))
        };
        let files: Vec<(usize, String, Vec<u8>, Option<PathBuf>)> = self
            .encrypt
            .files
            .iter()
            .enumerate()
            .map(|(i, e)| (i, e.name.clone(), e.data.clone(), e.path.clone()))
            .collect();
        let total = files.len();

        let job = Arc::new(Mutex::new(crate::types::BatchJob::new(total)));
        self.encrypt.batch_summary = None;
        self.encrypt.job = Some(Arc::clone(&job));

        let ctx = ctx.clone();
        // Post-quantum crypto (esp. unoptimized debug builds) can use more
        // stack than the default ~2 MiB thread stack provides; spawn with a
        // larger stack to avoid a silent stack-overflow crash.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                // Resolve the FIDO2 second factor once for the whole batch: it
                // means touching hardware, so files reuse the same secret
                // rather than prompting a touch per file.
                let target = match resolve_encrypt_target(target) {
                    Ok(t) => t,
                    Err(msg) => {
                        for (i, ..) in &files {
                            job.lock()
                                .unwrap()
                                .results
                                .push((*i, OpStatus::Err(msg.clone())));
                        }
                        job.lock().unwrap().finished = true;
                        ctx.request_repaint();
                        return;
                    }
                };
                // Resolved once for the whole batch, same reasoning as the
                // FIDO2 secret above: re-reading the signing key and
                // re-prompting for its passphrase per file would be a much
                // worse experience than a single upfront resolution. A
                // resolve failure here (bad path, unreadable key) is
                // reported the same way a FIDO2 resolve failure is above -
                // it means the user configured audit logging but it's
                // broken, which should be visible, not silently skipped.
                #[cfg(feature = "audit")]
                let audit_target = match crate::audit_log::AuditTarget::resolve(
                    &audit_settings.0,
                    &audit_settings.1,
                    &audit_settings.2,
                    &audit_settings.3,
                ) {
                    Ok(t) => t,
                    Err(msg) => {
                        for (i, ..) in &files {
                            job.lock().unwrap().results.push((
                                *i,
                                OpStatus::Err(format!("audit log misconfigured: {msg}")),
                            ));
                        }
                        job.lock().unwrap().finished = true;
                        ctx.request_repaint();
                        return;
                    }
                };
                for (i, name, data, path) in files {
                    let out_name = format!("{name}.pqf");
                    let out_path = resolve_out_path(&output_dir, &out_name, path);
                    let original_size = data.len() as u64;
                    {
                        let mut g = job.lock().unwrap();
                        g.current_file_bytes_done = 0;
                        g.current_file_bytes_total = original_size;
                    }
                    let job_progress = Arc::clone(&job);
                    let ctx_progress = ctx.clone();
                    let progress = move |done: u64, _total: u64| {
                        job_progress.lock().unwrap().current_file_bytes_done = done;
                        ctx_progress.request_repaint();
                    };
                    let status = encrypt_entry(
                        &target,
                        &data,
                        original_size,
                        &out_name,
                        out_path,
                        compress,
                        compress_level,
                        pad_recipients,
                        pad,
                        stealth,
                        fec,
                        #[cfg(feature = "audit")]
                        audit_target.as_ref(),
                        confirm,
                        &progress,
                    );
                    {
                        let mut g = job.lock().unwrap();
                        g.done += 1;
                        g.current_file_bytes_done = 0;
                        g.current_file_bytes_total = 0;
                        g.results.push((i, status));
                    }
                    ctx.request_repaint();
                }
                job.lock().unwrap().finished = true;
                ctx.request_repaint();
            })
            .expect("failed to spawn encrypt worker thread");
    }

    // Enqueue files for frame-by-frame processing on WASM. `target` is
    // already resolved: either built synchronously (None/Keyfile second
    // factor, or no passphrase mode at all) or resumed after an async
    // WebAuthn PRF derivation completed (see `poll_encrypt_webauthn`).
    #[cfg(target_arch = "wasm32")]
    fn run_encrypt_wasm(&mut self, target: ResolvedEncryptTarget) {
        let queue: Vec<(usize, String, Vec<u8>)> = self
            .encrypt
            .files
            .iter()
            .enumerate()
            .map(|(i, e)| (i, e.name.clone(), e.data.clone()))
            .collect();
        self.encrypt.wasm_target = Some(target);
        self.encrypt.wasm_total = queue.len();
        self.encrypt.wasm_done = 0;
        self.encrypt.wasm_queue = queue;
    }

    // Called once per egui frame when the WASM queue is non-empty.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn tick_encrypt_wasm(&mut self, ctx: &egui::Context) {
        if self.encrypt.wasm_queue.is_empty() {
            return;
        }
        let (idx, name, data) = self.encrypt.wasm_queue.remove(0);
        // Browser limit: WASM addressing is 32-bit, so files ≥ 4 GiB cannot be processed.
        if data.len() > u32::MAX as usize {
            if idx < self.encrypt.files.len() {
                self.encrypt.files[idx].status = OpStatus::Err(format!(
                    "File too large for browser ({:.1} GiB). Use the desktop app (limit: 4 GiB).",
                    data.len() as f64 / 1_073_741_824.0
                ));
            }
            self.encrypt.wasm_done += 1;
            ctx.request_repaint();
            return;
        }
        let out_name = format!("{name}.pqf");
        let original_size = data.len() as u64;
        let pad_recipients = self.encrypt.pad_recipients;
        let pad = self.encrypt.pad;
        let stealth = self.encrypt.stealth;
        #[cfg(feature = "fec")]
        let fec = self.encrypt.fec;
        #[cfg(not(feature = "fec"))]
        let fec = false;
        let status = if let Some(target) = &self.encrypt.wasm_target {
            encrypt_entry(
                target,
                &data,
                original_size,
                &out_name,
                None,
                false,
                3,
                pad_recipients,
                pad,
                stealth,
                fec,
                false,
                &|_, _| {},
            )
        } else {
            OpStatus::Err("Encryption target was not resolved.".to_owned())
        };
        if idx < self.encrypt.files.len() {
            self.encrypt.files[idx].status = status;
        }
        self.encrypt.wasm_done += 1;

        if self.encrypt.wasm_queue.is_empty() {
            let ok = self
                .encrypt
                .files
                .iter()
                .filter(|e| matches!(e.status, OpStatus::Ok(_)))
                .count();
            let err = self.encrypt.files.len() - ok;
            if err == 0 {
                self.toasts.success(format!(
                    "{ok} file{} encrypted successfully.",
                    if ok == 1 { "" } else { "s" }
                ));
            } else {
                self.toasts.error(format!("{ok} succeeded, {err} failed."));
            }
            // All done: apply auto-clear if every file succeeded.
            let all_ok = self.settings.auto_clear
                && self
                    .encrypt
                    .files
                    .iter()
                    .all(|e| matches!(e.status, OpStatus::Ok(_)));
            if all_ok {
                self.encrypt.recipients.clear();
                self.encrypt.files.clear();
                self.encrypt.wasm_total = 0;
                self.encrypt.wasm_done = 0;
                self.encrypt.passphrase.zeroize();
                self.encrypt.passphrase_confirm.zeroize();
                self.encrypt.factor.wipe_secrets();
            }
            self.encrypt.wasm_target = None;
        }

        ctx.request_repaint();
    }

    pub(crate) fn show_encrypt(&mut self, ui: &mut egui::Ui, dark: bool) {
        if tab_heading_help(ui, "Encrypt Files", dark) {
            self.help_modal_open = Some(Tab::Encrypt);
        }
        ui.label(
            RichText::new("Encrypt one or more files to one or more recipients.")
                .size(13.0)
                .color(c_subtext(dark)),
        );
        ui.add_space(14.0);

        #[cfg(not(target_arch = "wasm32"))]
        let job_running = self.encrypt.job.is_some();
        #[cfg(target_arch = "wasm32")]
        let job_running = !self.encrypt.wasm_queue.is_empty() || {
            #[cfg(feature = "webauthn-prf")]
            let waiting = self.encrypt.webauthn_derive_pending.is_some();
            #[cfg(not(feature = "webauthn-prf"))]
            let waiting = false;
            waiting
        };

        crate::widgets::seg_tabs(
            ui,
            &mut self.encrypt.mode,
            &[
                ("Public Key", EncryptMode::PublicKey),
                ("Passphrase", EncryptMode::Passphrase),
            ],
            dark,
        );

        match self.encrypt.mode {
            EncryptMode::PublicKey => {
                match self.show_recipients_card(ui, dark, job_running) {
                    ListAction::Remove(i) => {
                        self.encrypt.recipients.remove(i);
                    }
                    ListAction::ClearAll => {
                        self.encrypt.recipients.clear();
                        self.encrypt.batch_summary = None;
                    }
                    ListAction::None => {}
                }
                ui.add_space(14.0);
            }
            EncryptMode::Passphrase => {
                self.show_encrypt_passphrase_card(ui, dark, job_running);
                ui.add_space(14.0);
                self.show_second_factor_card(ui, dark, job_running, true);
                ui.add_space(14.0);
            }
        }

        match self.show_files_card(ui, dark, job_running) {
            ListAction::Remove(i) => {
                self.encrypt.files.remove(i);
            }
            ListAction::ClearAll => {
                self.encrypt.files.clear();
                self.encrypt.batch_summary = None;
            }
            ListAction::None => {}
        }
        ui.add_space(14.0);

        #[cfg(not(target_arch = "wasm32"))]
        if self.encrypt.mode == EncryptMode::PublicKey {
            self.show_compress_card(ui, dark);
        }

        self.show_padding_stealth_card(ui, dark);

        self.show_encrypt_button(ui, dark, job_running);
        self.show_encrypt_progress(ui, dark);

        // Batch summary after job completes
        if let Some(summary) = self.encrypt.batch_summary.clone() {
            show_status(ui, &summary, dark);
        }

        let first_err = self.encrypt.files.iter().find_map(|e| {
            if let OpStatus::Err(m) = &e.status {
                Some(m.as_str())
            } else {
                None
            }
        });
        if let Some(msg) = first_err {
            show_status(ui, &OpStatus::Err(msg.to_owned()), dark);
        }

        // ── Watchfolder section (native only, public-key mode only) ──────────
        #[cfg(not(target_arch = "wasm32"))]
        if self.encrypt.mode == EncryptMode::PublicKey {
            self.show_watchfolder_section(ui, dark);
        }
    }

    fn show_encrypt_passphrase_card(&mut self, ui: &mut egui::Ui, dark: bool, job_running: bool) {
        section_label(ui, "PASSPHRASE", dark);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.add_enabled(
                !job_running,
                egui::TextEdit::singleline(&mut *self.encrypt.passphrase)
                    .hint_text("Enter passphrase…")
                    .password(!self.encrypt.passphrase_visible)
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !job_running,
                    egui::TextEdit::singleline(&mut *self.encrypt.passphrase_confirm)
                        .hint_text("Confirm passphrase…")
                        .password(!self.encrypt.passphrase_visible)
                        .desired_width(ui.available_width() - 60.0),
                );
                if ui
                    .checkbox(&mut self.encrypt.passphrase_visible, "show")
                    .changed()
                {}
            });
            if !self.encrypt.passphrase.is_empty()
                && !self.encrypt.passphrase_confirm.is_empty()
                && *self.encrypt.passphrase != *self.encrypt.passphrase_confirm
            {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Passphrases do not match.")
                        .size(12.0)
                        .color(c_red(dark)),
                );
            }
        });
        ui.label(
            RichText::new(
                "No key pair needed: the file is encrypted directly with this passphrase \
                 (v10 format). Anyone with the passphrase (and second factor, if set below) \
                 can decrypt it.",
            )
            .size(11.5)
            .color(c_subtext(dark)),
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn show_watchfolder_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        use crate::colors::{c_green, c_overlay, c_text};
        use crate::widgets::scrollable_list;

        ui.add_space(20.0);
        section_label(ui, "WATCH FOLDER (AUTO-ENCRYPT)", dark);
        ui.label(
            RichText::new(
                "Encrypt every new file that appears in a directory automatically. \
                 Uses the recipients configured above.",
            )
            .size(12.0)
            .color(c_subtext(dark)),
        );
        ui.add_space(6.0);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            // Captured before entering `horizontal`: inside a horizontal layout,
            // `ui.available_width()` reports f32::INFINITY (the row has no end
            // yet), which previously fed an infinite desired_width into
            // TextEdit and crashed egui's layout code with a NaN rect.
            let row_w = ui.available_width();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Watch folder:")
                        .size(13.0)
                        .color(c_subtext(dark)),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.encrypt.watch_dir)
                        .hint_text("/path/to/folder")
                        .desired_width((row_w - 80.0).max(50.0)),
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("Browse…").size(12.0).color(c_text(dark)))
                            .fill(c_surface0(dark)),
                    )
                    .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_title("Choose folder to watch")
                        .pick_folder()
                    {
                        self.encrypt.watch_dir = p.to_string_lossy().into_owned();
                    }
                }
            });
            if !self.encrypt.watch_log.is_empty() {
                ui.add_space(4.0);
                scrollable_list(ui, "encrypt_watch_log", 80.0, c_card(dark), |ui| {
                    for entry in self.encrypt.watch_log.iter().rev().take(50) {
                        let (prefix, color) = match entry.level {
                            crate::types::WatchLogLevel::Ok => ('✔', c_green(dark)),
                            crate::types::WatchLogLevel::Warn => ('⚠', c_yellow(dark)),
                            crate::types::WatchLogLevel::Err => ('✖', c_red(dark)),
                        };
                        ui.label(
                            RichText::new(format!("{prefix} {}", entry.text))
                                .size(11.5)
                                .color(color),
                        );
                    }
                });
            }
        });
        ui.add_space(8.0);

        let can_start = !self.encrypt.watch_dir.is_empty() && !self.encrypt.recipients.is_empty();
        if self.encrypt.watch_active {
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("⏹  Stop Watching")
                            .size(14.0)
                            .color(c_chrome(dark))
                            .strong(),
                    )
                    .fill(c_accent(dark))
                    .min_size(Vec2::new(170.0, 32.0)),
                )
                .clicked()
            {
                self.stop_watch();
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Watching: {}", self.encrypt.watch_dir))
                    .size(12.0)
                    .color(c_overlay(dark)),
            );
        } else {
            if ui
                .add_enabled(
                    can_start,
                    egui::Button::new(
                        RichText::new("▶  Watch This Folder")
                            .size(14.0)
                            .color(c_chrome(dark))
                            .strong(),
                    )
                    .fill(c_accent(dark))
                    .min_size(Vec2::new(170.0, 32.0)),
                )
                .on_disabled_hover_text("Set a folder and add at least one recipient first.")
                .clicked()
            {
                self.start_watch(ui.ctx());
            }
            if !can_start {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Set a folder path and add recipients to enable watching.")
                        .size(12.0)
                        .color(c_overlay(dark)),
                );
            }
        }
    }

    fn show_recipients_card(
        &mut self,
        ui: &mut egui::Ui,
        dark: bool,
        job_running: bool,
    ) -> ListAction {
        let mut action = ListAction::None;
        section_label(ui, "RECIPIENTS", dark);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            file_row(
                ui,
                "CA verifying key (only needed for certificate recipients)",
                &mut self.encrypt.ca_key,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(6.0);
            file_row(
                ui,
                "CA revocation list (optional)",
                &mut self.encrypt.ca_revocations,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let n = self.encrypt.recipients.len();
                if n == 0 {
                    ui.label(
                        RichText::new(
                            "No recipients. Browse or drag and drop a public key or certificate",
                        )
                        .size(13.0)
                        .color(c_overlay(dark)),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("{n} recipient{}", if n == 1 { "" } else { "s" }))
                            .size(13.0)
                            .color(c_subtext(dark)),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !job_running
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new("+ Add Recipient…")
                                        .size(13.0)
                                        .color(c_text(dark)),
                                )
                                .fill(c_surface0(dark)),
                            )
                            .clicked()
                    {
                        pick_file(Arc::clone(&self.encrypt.pubkey.pending), "PEM", &["pem"]);
                    }
                    let n = self.encrypt.recipients.len();
                    if !job_running
                        && n > 0
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Clear all").size(12.0).color(c_subtext(dark)),
                                )
                                .fill(Color32::TRANSPARENT),
                            )
                            .clicked()
                    {
                        action = ListAction::ClearAll;
                    }
                });
            });
            if self.encrypt.recipients.len() > 1 {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Multiple recipients switch this file to the anonymized v8/v9 format \
                         and disable Compress and Stealth mode. A recipient cannot be added \
                         anonymously to an already-encrypted file later - Add Recipient (Decrypt \
                         tab) reveals that a recipient was added.",
                    )
                    .size(11.5)
                    .color(c_overlay(dark)),
                );
            }
            if !self.encrypt.recipients.is_empty() {
                ui.add_space(6.0);
                #[cfg(target_arch = "wasm32")]
                let mut remember_idx: Option<usize> = None;
                scrollable_list(ui, "encrypt_recipients", 154.0, c_card(dark), |ui| {
                    for (i, r) in self.encrypt.recipients.iter().enumerate() {
                        let remove = recipient_row(ui, &r.variant_name, &r.name, job_running, dark);
                        if remove && matches!(action, ListAction::None) {
                            action = ListAction::Remove(i);
                        }
                        #[cfg(target_arch = "wasm32")]
                        if !job_running
                            && ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("☆ Remember")
                                            .size(11.0)
                                            .color(c_subtext(dark)),
                                    )
                                    .fill(Color32::TRANSPARENT),
                                )
                                .on_hover_text(
                                    "Save this public key in the Keys tab for future sessions",
                                )
                                .clicked()
                        {
                            #[cfg(target_arch = "wasm32")]
                            {
                                remember_idx = Some(i);
                            }
                        }
                    }
                });
                #[cfg(target_arch = "wasm32")]
                if let Some(i) = remember_idx {
                    if let Some(r) = self.encrypt.recipients.get(i) {
                        let label = r.name.clone();
                        let pem = r.pem.clone();
                        if !self.keys.wasm_saved_pubkeys.iter().any(|(_, p)| p == &pem) {
                            self.keys.wasm_saved_pubkeys.push((label, pem));
                        }
                    }
                }
            }
        });
        show_status(ui, &self.encrypt.recipient_error, dark);
        action
    }

    fn show_files_card(&mut self, ui: &mut egui::Ui, dark: bool, job_running: bool) -> ListAction {
        let mut action = ListAction::None;
        section_label(ui, "FILES TO ENCRYPT", dark);
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.horizontal(|ui| {
                if self.encrypt.files.is_empty() {
                    ui.label(
                        RichText::new("No files added. Browse or drag and drop")
                            .size(13.0)
                            .color(c_overlay(dark)),
                    );
                } else {
                    let n = self.encrypt.files.len();
                    ui.label(
                        RichText::new(format!("{n} file{}", if n == 1 { "" } else { "s" }))
                            .size(13.0)
                            .color(c_subtext(dark)),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !job_running
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new("+ Add Files…").size(13.0).color(c_text(dark)),
                                )
                                .fill(c_surface0(dark)),
                            )
                            .clicked()
                    {
                        pick_files(Arc::clone(&self.encrypt.batch_pending));
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    if !job_running
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new("+ Add Folder…")
                                        .size(13.0)
                                        .color(c_text(dark)),
                                )
                                .fill(c_surface0(dark)),
                            )
                            .on_hover_text("Recursively add every file inside a folder")
                            .clicked()
                    {
                        pick_folder_files(Arc::clone(&self.encrypt.batch_pending));
                    }
                    if !job_running
                        && !self.encrypt.files.is_empty()
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Clear all").size(12.0).color(c_subtext(dark)),
                                )
                                .fill(Color32::TRANSPARENT),
                            )
                            .clicked()
                    {
                        action = ListAction::ClearAll;
                    }
                });
            });
            if !self.encrypt.files.is_empty() {
                ui.add_space(6.0);
                scrollable_list(ui, "encrypt_files", 154.0, c_card(dark), |ui| {
                    for (i, entry) in self.encrypt.files.iter().enumerate() {
                        let remove =
                            file_entry_row(ui, &entry.name, &entry.status, job_running, dark);
                        if remove && matches!(action, ListAction::None) {
                            action = ListAction::Remove(i);
                        }
                    }
                });
            } else {
                // Show recently used files when the list is empty (native only).
                #[cfg(not(target_arch = "wasm32"))]
                if !self.recent_encrypt_files.is_empty() && !job_running {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Recent:").size(11.5).color(c_subtext(dark)));
                    let mut to_add: Option<std::path::PathBuf> = None;
                    for path_str in self.recent_encrypt_files.iter().take(5) {
                        let path = std::path::Path::new(path_str);
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| path_str.clone());
                        if path.exists()
                            && ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(&name).size(12.0).color(c_text(dark)),
                                    )
                                    .fill(Color32::TRANSPARENT),
                                )
                                .on_hover_text(path_str.as_str())
                                .clicked()
                        {
                            to_add = Some(path.to_path_buf());
                        }
                    }
                    if let Some(p) = to_add {
                        if let Ok(data) = std::fs::read(&p) {
                            let name = p
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            self.encrypt.files.push(crate::types::MultiFileEntry {
                                name,
                                data,
                                path: Some(p),
                                status: crate::types::OpStatus::None,
                            });
                        }
                    }
                }
            }
        });
        action
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn show_compress_card(&mut self, ui: &mut egui::Ui, dark: bool) {
        let single_recipient = self.encrypt.recipients.len() == 1;
        let multi_recipient = self.encrypt.recipients.len() > 1;
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled(
                    single_recipient,
                    egui::Checkbox::new(&mut self.encrypt.compress, ""),
                );
                let compress_lbl = ui.label(
                    RichText::new("Compress before encrypting (zstd, single recipient only)")
                        .size(13.0)
                        .color(if single_recipient {
                            c_text(dark)
                        } else {
                            c_overlay(dark)
                        }),
                );
                if multi_recipient {
                    compress_lbl.on_hover_text(
                        "Compression is disabled for multi-recipient files because content \
                         length leaks information about the plaintext across independently \
                         keyed slots.",
                    );
                }
                if single_recipient && self.encrypt.compress {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Slider::new(&mut self.encrypt.compress_level, 1..=22).text(""),
                        )
                        .on_hover_text(
                            "Compression level (1=fastest, 22=best; levels 20-22 are very slow)",
                        );
                        ui.label(RichText::new("Level:").size(12.0).color(c_subtext(dark)));
                    });
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_enabled(
                    multi_recipient,
                    egui::Checkbox::new(&mut self.encrypt.pad_recipients, ""),
                );
                ui.label(
                    RichText::new(
                        "Pad recipient count to next power of two (v9, multiple recipients only)",
                    )
                    .size(13.0)
                    .color(if multi_recipient {
                        c_text(dark)
                    } else {
                        c_overlay(dark)
                    }),
                )
                .on_hover_text(
                    "Adds random dummy slots so an observer cannot determine the exact \
                     number of real recipients. Produces v9 format instead of v8.",
                );
            });
        });
        ui.add_space(14.0);
    }

    /// Padmé length padding and stealth mode. Shown on both native and WASM
    /// builds (unlike compression, neither depends on platform-specific
    /// crates), so this is a separate card from `show_compress_card`.
    fn show_padding_stealth_card(&mut self, ui: &mut egui::Ui, dark: bool) {
        let single_recipient = self.encrypt.recipients.len() == 1;
        let multi_recipient = self.encrypt.recipients.len() > 1;
        #[cfg(not(target_arch = "wasm32"))]
        let compress_active = self.encrypt.compress;
        #[cfg(target_arch = "wasm32")]
        let compress_active = false;

        let pad_enabled = !compress_active;
        let stealth_enabled = single_recipient && !compress_active;

        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled(pad_enabled, egui::Checkbox::new(&mut self.encrypt.pad, ""));
                ui.label(
                    RichText::new("Pad plaintext length (hides exact file size)")
                        .size(13.0)
                        .color(if pad_enabled {
                            c_text(dark)
                        } else {
                            c_overlay(dark)
                        }),
                )
                .on_hover_text(
                    "Rounds the ciphertext length to a coarser bucket (at most ~12% overhead) \
                     so an observer watching file sizes cannot determine the exact plaintext \
                     length. The true size still travels inside the authenticated header; \
                     decrypting strips the padding back off automatically, with nothing to \
                     configure on the Decrypt tab. Not available together with compression \
                     (compression would shrink the padding back down, defeating it).",
                );
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_enabled(
                    stealth_enabled,
                    egui::Checkbox::new(&mut self.encrypt.stealth, ""),
                );
                let stealth_lbl = ui.label(
                    RichText::new("Stealth mode (no magic bytes, single recipient only)")
                        .size(13.0)
                        .color(if stealth_enabled {
                            c_text(dark)
                        } else {
                            c_overlay(dark)
                        }),
                );
                stealth_lbl.on_hover_text(
                    "Omits the .pqf magic bytes, version byte, and KEM variant field entirely, \
                     so the output is not identifiable as pqfile ciphertext to an observer. \
                     Decrypting requires checking \"Stealth mode\" on the Decrypt tab yourself - \
                     there is nothing left on the file to auto-detect this.",
                );
            });
            if multi_recipient && self.encrypt.stealth {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Stealth mode requires exactly one recipient; ignored for this batch.",
                    )
                    .size(11.5)
                    .color(c_yellow(dark)),
                );
            }
            #[cfg(feature = "fec")]
            {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Checkbox::new(&mut self.encrypt.fec, ""));
                    ui.label(
                        RichText::new("Error-correction sidecar (cold-storage resilience)")
                            .size(13.0)
                            .color(c_text(dark)),
                    )
                    .on_hover_text(
                        "Writes a separate Reed-Solomon parity file alongside the output \
                             (named <output>.fec), protecting against bit rot on cold storage - \
                             rebuilds up to 64 damaged 256-byte shards per 256 KiB (a bad \
                             sector, a scratch, a truncated tail). Adds about 8% to the size. \
                             Does not help \
                             against deliberate tampering, which the normal authentication \
                             already detects and rejects regardless of this setting.",
                    );
                });
            }
        });
        ui.add_space(14.0);
    }

    fn show_encrypt_button(&mut self, ui: &mut egui::Ui, dark: bool, job_running: bool) {
        let n = self.encrypt.files.len();
        // Mirrors build_encrypt_target's own per-mode validation: Passphrase
        // mode has no recipient list at all, so gating on encrypt_recipients
        // unconditionally left the button permanently disabled in that mode.
        let target_ready = match self.encrypt.mode {
            EncryptMode::PublicKey => !self.encrypt.recipients.is_empty(),
            EncryptMode::Passphrase => !self.encrypt.passphrase.is_empty(),
        };
        let ready = target_ready && n > 0 && !job_running;
        let btn_label = if n == 0 {
            "🔒  Encrypt All".to_owned()
        } else {
            format!("🔒  Encrypt All ({n})")
        };
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    ready,
                    egui::Button::new(
                        RichText::new(&btn_label)
                            .size(14.0)
                            .color(c_chrome(dark))
                            .strong(),
                    )
                    .fill(c_accent(dark))
                    .min_size(Vec2::new(170.0, 32.0)),
                )
                .clicked()
                || (ready
                    && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter)))
            {
                self.handle_encrypt_all(ui.ctx());
            }
            if job_running {
                ui.add(egui::Spinner::new().size(20.0).color(c_accent(dark)));
            }
        });
        if !ready && !job_running {
            ui.add_space(4.0);
            let hint = match self.encrypt.mode {
                EncryptMode::PublicKey => {
                    "Add at least one recipient key and one file to continue."
                }
                EncryptMode::Passphrase => {
                    "Enter a passphrase and add at least one file to continue."
                }
            };
            ui.label(RichText::new(hint).size(12.0).color(c_overlay(dark)));
        }
        // Output path preview for first file (native only).
        #[cfg(not(target_arch = "wasm32"))]
        if ready {
            if let Some(first) = self.encrypt.files.first() {
                let out_name = format!("{}.pqf", first.name);
                let preview: String = if self.settings.output_dir.is_empty() {
                    if let Some(ref p) = first.path {
                        let mut s = p.as_os_str().to_owned();
                        s.push(".pqf");
                        std::path::PathBuf::from(s).to_string_lossy().into_owned()
                    } else {
                        out_name
                    }
                } else {
                    std::path::PathBuf::from(&self.settings.output_dir)
                        .join(&out_name)
                        .to_string_lossy()
                        .into_owned()
                };
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Output: {preview}"))
                        .size(11.5)
                        .color(c_overlay(dark)),
                );
                if n > 1 {
                    ui.label(
                        RichText::new(format!("…and {} more", n - 1))
                            .size(11.5)
                            .color(c_overlay(dark)),
                    );
                }
            }
        }
    }

    fn show_encrypt_progress(&self, ui: &mut egui::Ui, dark: bool) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(job) = &self.encrypt.job {
            if let Ok(g) = job.try_lock() {
                let fraction = if g.total > 0 {
                    g.done as f32 / g.total as f32
                } else {
                    0.0
                };
                ui.add_space(10.0);
                ui.add(egui::ProgressBar::new(fraction).animate(true));
                if g.current_file_bytes_total > 0 {
                    let byte_frac =
                        g.current_file_bytes_done as f32 / g.current_file_bytes_total as f32;
                    ui.add_space(2.0);
                    ui.add(egui::ProgressBar::new(byte_frac).show_percentage());
                }
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Encrypting… {}/{}", g.done, g.total))
                        .size(12.0)
                        .color(c_subtext(dark)),
                );
            }
        }
        #[cfg(target_arch = "wasm32")]
        if self.encrypt.wasm_total > 0 {
            let fraction = self.encrypt.wasm_done as f32 / self.encrypt.wasm_total as f32;
            ui.add_space(10.0);
            ui.add(egui::ProgressBar::new(fraction).animate(!self.encrypt.wasm_queue.is_empty()));
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Encrypting… {}/{}",
                    self.encrypt.wasm_done, self.encrypt.wasm_total
                ))
                .size(12.0)
                .color(c_subtext(dark)),
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_out_path(
    output_dir: &Option<PathBuf>,
    out_name: &str,
    path: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(ref dir) = output_dir {
        Some(dir.join(out_name))
    } else {
        path.map(|p| {
            let mut s = p.as_os_str().to_owned();
            s.push(".pqf");
            PathBuf::from(s)
        })
    }
}

/// Wraps `data` with Padmé length padding when `pad` is set, otherwise reads it unchanged.
fn padded_reader(data: &[u8], original_size: u64, pad: bool) -> Box<dyn Read + '_> {
    if pad {
        Box::new(PadmeReader::new(Cursor::new(data), original_size))
    } else {
        Box::new(Cursor::new(data))
    }
}

/// [`EncryptTarget`] with any hardware-derived second factor already resolved
/// to bytes, ready to reuse across every file in the batch.
pub(crate) enum ResolvedEncryptTarget {
    PublicKeys(Vec<String>),
    Passphrase {
        passphrase: Zeroizing<String>,
        keyfile: Option<Zeroizing<Vec<u8>>>,
        fido2_secret: Option<Zeroizing<[u8; 32]>>,
        webauthn_secret: Option<Zeroizing<[u8; 32]>>,
    },
}

/// Resolves an [`EncryptTarget`] into a [`ResolvedEncryptTarget`], deriving
/// the FIDO2 secret (a blocking hardware touch) at most once regardless of
/// how many files the batch contains.
///
/// Never called with a WebAuthn enrollment present: deriving a WebAuthn PRF
/// secret is an async browser call, so `handle_encrypt_all`'s wasm branch
/// intercepts that case before this function runs (see `poll_encrypt_webauthn`).
fn resolve_encrypt_target(target: EncryptTarget) -> Result<ResolvedEncryptTarget, String> {
    match target {
        EncryptTarget::PublicKeys(pems) => Ok(ResolvedEncryptTarget::PublicKeys(pems)),
        EncryptTarget::Passphrase {
            passphrase,
            factors,
        } => {
            let (keyfile, fido2_secret) = factors.resolve()?;
            Ok(ResolvedEncryptTarget::Passphrase {
                passphrase,
                keyfile,
                fido2_secret,
                webauthn_secret: None,
            })
        }
    }
}

/// Folds an optional audit-log warning (see `log_event` in `encrypt_entry`)
/// into an already-successful [`OpStatus`], so a broken audit append stays
/// visible without turning a file that really did encrypt successfully into
/// a reported failure. A warning on an already-`Err` status is dropped: the
/// encrypt/save failure is the more important thing to report.
#[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
fn append_audit_warning(status: OpStatus, warning: Option<String>) -> OpStatus {
    match (status, warning) {
        (OpStatus::Ok(msg), Some(w)) => OpStatus::Ok(format!("{msg} (audit log warning: {w})")),
        (status, _) => status,
    }
}

#[allow(clippy::too_many_arguments)]
fn encrypt_entry(
    target: &ResolvedEncryptTarget,
    data: &[u8],
    original_size: u64,
    out_name: &str,
    out_path: Option<std::path::PathBuf>,
    compress: bool,
    compress_level: i32,
    pad_recipients: bool,
    pad: bool,
    stealth: bool,
    fec: bool,
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))] audit: Option<
        &crate::audit_log::AuditTarget,
    >,
    confirm: bool,
    progress: &dyn Fn(u64, u64),
) -> OpStatus {
    let chunk_size = adaptive_chunk_size(original_size);
    let (effective_path, effective_confirm) = (out_path, confirm);

    // Computed once regardless of which branch below actually encrypts,
    // since passphrase mode has no recipient key pair to fingerprint at all.
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    let key_fingerprint = match target {
        ResolvedEncryptTarget::PublicKeys(pems) => pqfile::keygen::fingerprint_pem(&pems[0]),
        ResolvedEncryptTarget::Passphrase { .. } => "passphrase".to_string(),
    };
    // Returns `Some(warning)` on a logging failure rather than swallowing
    // it: the encrypt itself already succeeded and its output is already on
    // disk, so this doesn't fail the whole operation, but a broken audit
    // log is exactly the kind of thing that should stay visible (matching
    // how a broken `--audit-log`/`--audit-key`/`--audit-recipient` resolve
    // above is already surfaced, not silently skipped).
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    let log_event = |out: &[u8]| -> Option<String> {
        audit.and_then(|t| t.append("encrypt", out, &key_fingerprint).err())
    };

    let pub_pems: &[String] = match target {
        ResolvedEncryptTarget::PublicKeys(pems) => pems.as_slice(),
        ResolvedEncryptTarget::Passphrase {
            passphrase,
            keyfile,
            fido2_secret,
            webauthn_secret,
        } => {
            let mut reader = padded_reader(data, original_size, pad);
            let mut out = Vec::new();
            let factor = if let Some(kf) = keyfile {
                pqfile::SecondFactor::Keyfile(kf)
            } else if let Some(hs) = fido2_secret {
                pqfile::SecondFactor::Fido2(hs)
            } else if let Some(p) = webauthn_secret {
                pqfile::SecondFactor::WebauthnPrf(p)
            } else {
                pqfile::SecondFactor::None
            };
            let result = encrypt::encrypt_stream_passphrase_with_factor(
                passphrase,
                factor,
                pqfile::KDF_DEFAULT_M_KIB,
                pqfile::KDF_DEFAULT_T_COST,
                pqfile::KDF_DEFAULT_P_COST,
                original_size,
                &mut *reader,
                &mut out,
            );
            return match result {
                Ok(()) => {
                    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                    let warning = log_event(&out);
                    let status = save_result_with_fec(
                        out_name,
                        &out,
                        effective_path,
                        effective_confirm,
                        fec,
                    );
                    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                    let status = append_audit_warning(status, warning);
                    status
                }
                Err(e) => OpStatus::Err(e.to_string()),
            };
        }
    };

    // Stealth mode is single-recipient only; a stale checkbox left checked after adding a
    // second recipient is silently ignored here rather than erroring, matching how `compress`
    // is already silently ignored for the multi-recipient branch below.
    if stealth && pub_pems.len() == 1 {
        let mut reader = padded_reader(data, original_size, pad);
        let mut out = Vec::new();
        let result =
            encrypt::encrypt_stream_stealth(&pub_pems[0], original_size, &mut *reader, &mut out);
        return match result {
            Ok(()) => {
                #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                let warning = log_event(&out);
                let status =
                    save_result_with_fec(out_name, &out, effective_path, effective_confirm, fec);
                #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                let status = append_audit_warning(status, warning);
                status
            }
            Err(e) => OpStatus::Err(e.to_string()),
        };
    }

    if pub_pems.len() == 1 {
        let mut out = Vec::new();
        let result = if compress {
            let mut reader = Cursor::new(data);
            encrypt::encrypt_stream_compressed(
                &pub_pems[0],
                original_size,
                chunk_size,
                compress_level,
                &mut reader,
                &mut out,
            )
        } else {
            let mut reader = padded_reader(data, original_size, pad);
            encrypt::encrypt_stream_with_progress(
                &pub_pems[0],
                original_size,
                chunk_size,
                &mut *reader,
                &mut out,
                progress,
            )
        };
        match result {
            Ok(()) => {
                #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                let warning = log_event(&out);
                let status =
                    save_result_with_fec(out_name, &out, effective_path, effective_confirm, fec);
                #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                let status = append_audit_warning(status, warning);
                status
            }
            Err(e) => OpStatus::Err(e.to_string()),
        }
    } else {
        let pem_refs: Vec<&str> = pub_pems.iter().map(|s| s.as_str()).collect();
        let mut reader = padded_reader(data, original_size, pad);
        let mut out = Vec::new();
        // v9: pad slot count to next power of two (stronger recipient-count anonymity)
        // v8: variant-blind slots, shuffled order (hides key types only)
        let result = if pad_recipients {
            encrypt::encrypt_stream_multi_anon_padded_with_progress(
                &pem_refs,
                original_size,
                &mut *reader,
                &mut out,
                progress,
            )
        } else {
            encrypt::encrypt_stream_multi_anon_with_progress(
                &pem_refs,
                original_size,
                &mut *reader,
                &mut out,
                progress,
            )
        };
        match result {
            Ok(()) => {
                #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                let warning = log_event(&out);
                let status =
                    save_result_with_fec(out_name, &out, effective_path, effective_confirm, fec);
                #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
                let status = append_audit_warning(status, warning);
                status
            }
            Err(e) => OpStatus::Err(e.to_string()),
        }
    }
}

fn recipient_row(
    ui: &mut egui::Ui,
    variant_name: &str,
    name: &str,
    job_running: bool,
    dark: bool,
) -> bool {
    let mut remove = false;
    let w = ui.available_width();
    ui.allocate_ui(egui::vec2(w, 22.0), |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !job_running {
                let resp = ui
                    .add(
                        egui::Button::new(RichText::new("x").size(11.0).color(c_overlay(dark)))
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE),
                    )
                    .on_hover_text("Remove recipient");
                // "x" alone isn't a useful accessible name, and on_hover_text
                // is mouse-only tooltip text AccessKit never sees.
                resp.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::Role::Button,
                        ui.is_enabled(),
                        "Remove recipient",
                    )
                });
                remove = resp.clicked();
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let badge_color = variant_badge_color(variant_name, dark);
                ui.label(
                    RichText::new(variant_name)
                        .size(11.0)
                        .color(badge_color)
                        .monospace(),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(RichText::new(name).size(13.0).color(c_text(dark))).truncate(),
                )
                .on_hover_text(name);
            });
        });
    });
    remove
}

fn file_entry_row(
    ui: &mut egui::Ui,
    name: &str,
    status: &OpStatus,
    job_running: bool,
    dark: bool,
) -> bool {
    let mut remove = false;
    let w = ui.available_width();
    ui.allocate_ui(egui::vec2(w, 22.0), |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !job_running {
                let resp = ui
                    .add(
                        egui::Button::new(RichText::new("x").size(11.0).color(c_overlay(dark)))
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE),
                    )
                    .on_hover_text("Remove file");
                // "x" alone isn't a useful accessible name, and on_hover_text
                // is mouse-only tooltip text AccessKit never sees.
                resp.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), "Remove file")
                });
                remove = resp.clicked();
            }
            match status {
                OpStatus::None => {}
                OpStatus::Ok(_) => {
                    ui.label(RichText::new("OK").size(12.0).color(c_green(dark)));
                }
                OpStatus::Err(m) => {
                    let display: String = m.chars().take(32).collect();
                    ui.label(RichText::new(display).size(12.0).color(c_red(dark)));
                }
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(RichText::new(name).size(13.0).color(c_text(dark))).truncate(),
                )
                .on_hover_text(name);
            });
        });
    });
    remove
}

fn variant_badge_color(variant_name: &str, dark: bool) -> eframe::egui::Color32 {
    use crate::colors::c_accent;
    if variant_name.starts_with("Hybrid") {
        if dark {
            eframe::egui::Color32::from_rgb(180, 120, 220)
        } else {
            eframe::egui::Color32::from_rgb(100, 40, 160)
        }
    } else if variant_name.contains("1024") {
        if dark {
            eframe::egui::Color32::from_rgb(100, 200, 240)
        } else {
            eframe::egui::Color32::from_rgb(0, 100, 160)
        }
    } else {
        c_accent(dark)
    }
}
