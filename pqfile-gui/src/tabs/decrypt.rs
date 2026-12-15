use crate::app::PqfileApp;
use crate::colors::{
    c_accent, c_card, c_chrome, c_green, c_overlay, c_red, c_subtext, c_surface0, c_surface1,
    c_text,
};
use crate::tabs::second_factor::SecondFactorInputs;
use crate::types::{DecryptMode, DecryptSubTab, OpStatus, Tab};
#[cfg(not(target_arch = "wasm32"))]
use crate::widgets::pick_folder_pqf;
use crate::widgets::{
    card, file_row, passphrase_row, pick_pqf_files, save_result, scrollable_list, section_label,
    seg_tabs, show_status, tab_heading_help,
};
use eframe::egui::{self, Color32, RichText, Stroke, Vec2};
use pqfile::{add_recipient, decrypt, keygen, rekey};
use std::io::Cursor;
use std::path::PathBuf;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// What to decrypt each file with, resolved once per batch: either a private
/// key, or a v10 passphrase with an optional second factor. Mirrors
/// `tabs::encrypt::EncryptTarget`.
enum DecryptTarget {
    PrivateKey {
        priv_pem: Zeroizing<String>,
        unlock_passphrase: Option<Zeroizing<String>>,
    },
    Passphrase {
        passphrase: Zeroizing<String>,
        factors: SecondFactorInputs,
    },
}

/// [`DecryptTarget`] with any hardware-derived second factor already resolved
/// to bytes, ready to reuse across every file in the batch.
enum ResolvedDecryptTarget {
    PrivateKey {
        priv_pem: Zeroizing<String>,
        unlock_passphrase: Option<Zeroizing<String>>,
    },
    Passphrase {
        passphrase: Zeroizing<String>,
        keyfile: Option<Zeroizing<Vec<u8>>>,
        fido2_secret: Option<Zeroizing<[u8; 32]>>,
        webauthn_secret: Option<Zeroizing<[u8; 32]>>,
    },
}

/// Never called with a WebAuthn enrollment present - see
/// `resolve_encrypt_target`'s docs for why.
fn resolve_decrypt_target(target: DecryptTarget) -> Result<ResolvedDecryptTarget, String> {
    match target {
        DecryptTarget::PrivateKey {
            priv_pem,
            unlock_passphrase,
        } => Ok(ResolvedDecryptTarget::PrivateKey {
            priv_pem,
            unlock_passphrase,
        }),
        DecryptTarget::Passphrase {
            passphrase,
            factors,
        } => {
            let (keyfile, fido2_secret) = factors.resolve()?;
            Ok(ResolvedDecryptTarget::Passphrase {
                passphrase,
                keyfile,
                fido2_secret,
                webauthn_secret: None,
            })
        }
    }
}

/// If `fec_sidecar` is present, transparently repairs `data` using it before
/// any decrypt path sees the bytes - the same "repair before the AEAD check
/// runs" shape as the CLI's `decrypt --fec`, adapted to the GUI's in-memory
/// data flow. Native only: the sidecar is auto-detected from a same-named
/// `<path>.fec` file next to the loaded input (see `handle_decrypt_batch`),
/// since there is no filesystem to find a companion file from in the
/// browser - WASM callers always pass `None`.
#[cfg(feature = "fec")]
fn maybe_repair_fec(
    data: &[u8],
    fec_sidecar: Option<&[u8]>,
) -> Result<Vec<u8>, pqfile::error::PqfileError> {
    match fec_sidecar {
        None => Ok(data.to_vec()),
        Some(sidecar) => {
            let mut reader = pqfile::fec::FecRepairReader::new(data, sidecar)?;
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut reader, &mut buf)
                .map_err(pqfile::error::PqfileError::Io)?;
            Ok(buf)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_entry(
    target: &ResolvedDecryptTarget,
    data: &[u8],
    stealth: bool,
    #[cfg(feature = "fec")] fec_sidecar: Option<&[u8]>,
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))] audit: Option<
        &crate::audit_log::AuditTarget,
    >,
    progress: &dyn Fn(u64, u64),
) -> Result<(Vec<u8>, Option<String>), pqfile::error::PqfileError> {
    #[cfg(feature = "fec")]
    let repaired = maybe_repair_fec(data, fec_sidecar)?;
    #[cfg(feature = "fec")]
    let data: &[u8] = &repaired;

    let result = match target {
        ResolvedDecryptTarget::PrivateKey {
            priv_pem,
            unlock_passphrase,
        } => {
            let pp = unlock_passphrase.as_deref().map(String::as_str);
            if stealth {
                // decrypt_stream_stealth has no progress callback; the byte
                // progress bar simply stays at 0 for stealth files.
                let mut cursor = Cursor::new(data);
                let mut out = Vec::new();
                decrypt::decrypt_stream_stealth(priv_pem, &mut cursor, &mut out, pp).map(|_| out)
            } else {
                let mut cursor = Cursor::new(data);
                let mut out = Vec::new();
                #[cfg(not(target_arch = "wasm32"))]
                let result = decrypt::decrypt_stream_parallel_with_progress(
                    priv_pem,
                    &mut cursor,
                    &mut out,
                    pp,
                    8, // parallel batch size (matches CLI default)
                    0, // total_hint unknown until header is parsed
                    progress,
                );
                // No parallel/progress-tracked decrypt on WASM (matches the
                // original wasm-only branch this replaces).
                #[cfg(target_arch = "wasm32")]
                let result = {
                    let _ = progress;
                    decrypt::decrypt_stream(priv_pem, &mut cursor, &mut out, pp)
                };
                result.map(|_| out)
            }
        }
        ResolvedDecryptTarget::Passphrase {
            passphrase,
            keyfile,
            fido2_secret,
            webauthn_secret,
        } => {
            let mut cursor = Cursor::new(data);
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
            let result = decrypt::decrypt_stream_passphrase_with_factor(
                passphrase,
                factor,
                pqfile::KDF_DEFAULT_M_KIB,
                pqfile::KDF_DEFAULT_T_COST,
                &mut cursor,
                &mut out,
            );
            result.map(|_| out)
        }
    };

    // Logs the ciphertext being decrypted (the artifact of record for a
    // decrypt event), never the recovered plaintext - mirrors what
    // `encrypt` logs (the produced ciphertext, never the plaintext). A
    // logging failure is carried back as a warning rather than swallowed
    // (matches `encrypt_entry`'s `log_event`/`append_audit_warning`) or
    // failing the decrypt outright: the plaintext is already recovered
    // successfully by this point.
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    let audit_warning = {
        let mut warning = None;
        if result.is_ok() {
            if let Some(t) = audit {
                let key_fingerprint = match target {
                    ResolvedDecryptTarget::PrivateKey { priv_pem, .. } => {
                        pqfile::keygen::fingerprint_pem(priv_pem)
                    }
                    ResolvedDecryptTarget::Passphrase { .. } => "passphrase".to_string(),
                };
                warning = t.append("decrypt", data, &key_fingerprint).err();
            }
        }
        warning
    };
    #[cfg(not(all(not(target_arch = "wasm32"), feature = "audit")))]
    let audit_warning: Option<String> = None;

    result.map(|out| (out, audit_warning))
}

/// Folds an optional audit-log warning (see `decrypt_entry`) into an
/// already-successful [`OpStatus`], so a broken audit append stays visible
/// without turning a file that really did decrypt successfully into a
/// reported failure. A warning alongside an already-`Err` status is
/// dropped: the decrypt/save failure is the more important thing to report.
/// Native-only: its one caller is the native batch-decrypt thread.
#[cfg(not(target_arch = "wasm32"))]
fn append_audit_warning(status: OpStatus, warning: Option<String>) -> OpStatus {
    match (status, warning) {
        (OpStatus::Ok(msg), Some(w)) => OpStatus::Ok(format!("{msg} (audit log warning: {w})")),
        (status, _) => status,
    }
}

/// Decrypt tab state, including its Rekey and Add Recipient sub-sections.
#[derive(Default)]
pub(crate) struct DecryptState {
    pub(crate) sub_tab: DecryptSubTab,
    pub(crate) privkey: crate::types::FileInput,
    pub(crate) files: Vec<crate::types::MultiFileEntry>,
    pub(crate) batch_pending: crate::types::BatchPending,
    /// Passphrase unlocking `privkey` itself, when that key is passphrase-encrypted.
    /// Unrelated to `v10_passphrase` below (v10 has no key pair at all).
    pub(crate) passphrase: zeroize::Zeroizing<String>,
    /// A private key, or a v10 passphrase-only file with no key pair.
    pub(crate) mode: DecryptMode,
    pub(crate) v10_passphrase: zeroize::Zeroizing<String>,
    pub(crate) factor: crate::tabs::second_factor::SecondFactorState,
    /// Outstanding async PRF derivation for an in-progress decrypt batch, the
    /// decrypt-side analogue of `EncryptState::webauthn_derive_pending`.
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn_derive_pending: Option<crate::types::WebAuthnPending<Zeroizing<[u8; 32]>>>,
    /// Passphrase to resume decrypting with once `webauthn_derive_pending`
    /// resolves (the field itself is zeroized as soon as the batch starts).
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) webauthn_resume: Option<zeroize::Zeroizing<String>>,
    /// File(s) were written with Encrypt tab's Stealth mode (no magic bytes to auto-detect).
    pub(crate) stealth: bool,
    pub(crate) status: crate::types::OpStatus,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) batch_job: Option<crate::types::BatchJobHandle>,
    pub(crate) batch_summary: Option<crate::types::OpStatus>,
    pub(crate) rekey: ReencapState,
    pub(crate) add_recipient: ReencapState,
}

/// Shared shape of the Rekey and Add Recipient sub-sections: both recover a
/// file's session key with an existing private key and re-encapsulate it for
/// a new recipient public key.
#[derive(Default)]
pub(crate) struct ReencapState {
    pub(crate) privkey: crate::types::FileInput,
    pub(crate) passphrase: zeroize::Zeroizing<String>,
    pub(crate) passphrase_visible: bool,
    pub(crate) new_pubkey: crate::types::FileInput,
    pub(crate) input: crate::types::FileInput,
    pub(crate) status: crate::types::OpStatus,
}

impl PqfileApp {
    // `ctx` only feeds the native worker thread and the web passkey prompt.
    #[cfg_attr(
        all(target_arch = "wasm32", not(feature = "webauthn-prf")),
        allow(unused_variables)
    )]
    pub(crate) fn handle_decrypt_batch(&mut self, ctx: &egui::Context) {
        if self.decrypt.files.is_empty() {
            self.decrypt.status = OpStatus::Err("Add at least one .pqf file.".to_owned());
            return;
        }
        let target = match self.build_decrypt_target() {
            Ok(t) => t,
            Err(msg) => {
                self.decrypt.status = OpStatus::Err(msg);
                return;
            }
        };
        self.decrypt.status = OpStatus::None;
        self.decrypt.batch_summary = None;
        // The batch holds its own copies now; don't leave the secrets sitting
        // in the text fields, whatever the outcome.
        self.decrypt.passphrase.zeroize();
        self.decrypt.v10_passphrase.zeroize();
        self.decrypt.factor.zeroize_pin();

        let stealth = self.decrypt.stealth && self.decrypt.mode == DecryptMode::PrivateKey;

        #[cfg(not(target_arch = "wasm32"))]
        {
            let confirm = self.settings.confirm_overwrite;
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
                .decrypt
                .files
                .iter()
                .enumerate()
                .map(|(i, e)| (i, e.name.clone(), e.data.clone(), e.path.clone()))
                .collect();
            let total = files.len();

            let job = Arc::new(Mutex::new(crate::types::BatchJob::new(total)));
            self.decrypt.batch_job = Some(Arc::clone(&job));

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
                    let target = match resolve_decrypt_target(target) {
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
                    // Resolved once for the whole batch - see the matching
                    // comment in tabs/encrypt.rs's start_encrypt_job.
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
                        // Reset per-file byte progress.
                        {
                            let mut g = job.lock().unwrap();
                            g.current_file_bytes_done = 0;
                            g.current_file_bytes_total = 0;
                        }
                        let job_progress = Arc::clone(&job);
                        let ctx_progress = ctx.clone();
                        let progress = move |done: u64, total: u64| {
                            let mut g = job_progress.lock().unwrap();
                            g.current_file_bytes_done = done;
                            g.current_file_bytes_total = total;
                            drop(g);
                            ctx_progress.request_repaint();
                        };
                        // Auto-detect a `<path>.fec` sidecar next to the loaded
                        // file (if any) and use it to transparently repair bit
                        // rot before decrypting - see `maybe_repair_fec`'s docs
                        // for why this is native-only.
                        #[cfg(feature = "fec")]
                        let fec_bytes: Option<Vec<u8>> = path.as_deref().and_then(|p| {
                            let mut fec_path = p.as_os_str().to_owned();
                            fec_path.push(".fec");
                            std::fs::read(fec_path).ok()
                        });
                        let result = decrypt_entry(
                            &target,
                            &data,
                            stealth,
                            #[cfg(feature = "fec")]
                            fec_bytes.as_deref(),
                            #[cfg(feature = "audit")]
                            audit_target.as_ref(),
                            &progress,
                        );
                        let status = match result {
                            Ok((plain, audit_warning)) => {
                                // Strip .pqf from name (which may be a relative path like subdir/file.txt.pqf)
                                let out_name = if name.ends_with(".pqf") {
                                    name[..name.len() - 4].to_owned()
                                } else {
                                    name.clone()
                                };
                                let out_path = if let Some(ref dir) = output_dir {
                                    Some(dir.join(&out_name))
                                } else {
                                    path.map(|p| p.with_extension(""))
                                };
                                let status = save_result(&out_name, &plain, out_path, confirm);
                                append_audit_warning(status, audit_warning)
                            }
                            Err(e) => OpStatus::Err(e.to_string()),
                        };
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
                .expect("failed to spawn decrypt worker thread");
        }

        #[cfg(target_arch = "wasm32")]
        {
            match target {
                #[cfg(feature = "webauthn-prf")]
                DecryptTarget::Passphrase {
                    passphrase,
                    factors:
                        SecondFactorInputs {
                            webauthn: Some(enrollment),
                            ..
                        },
                } => {
                    // WebAuthn PRF derivation is an async browser prompt, so
                    // it can't resolve synchronously the way every other
                    // second factor does. Kick it off and stop here -
                    // poll_decrypt_webauthn resumes once it sees the result.
                    self.decrypt.webauthn_resume = Some(passphrase);
                    let pending: crate::types::WebAuthnPending<Zeroizing<[u8; 32]>> =
                        std::sync::Arc::new(std::sync::Mutex::new(None));
                    self.decrypt.webauthn_derive_pending = Some(std::sync::Arc::clone(&pending));
                    let ctx = ctx.clone();
                    wasm_bindgen_futures::spawn_local(async move {
                        let result = crate::webauthn::derive_secret(&enrollment).await;
                        *pending.lock().unwrap() = Some(result);
                        ctx.request_repaint();
                    });
                }
                other => match resolve_decrypt_target(other) {
                    Ok(resolved) => self.run_decrypt_wasm(resolved, stealth),
                    Err(msg) => self.decrypt.status = OpStatus::Err(msg),
                },
            }
        }
    }

    /// Called once per frame: drains an outstanding WebAuthn PRF derivation
    /// kicked off by `handle_decrypt_batch` and, once it resolves, runs the
    /// decrypt batch that was deferred waiting for it.
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    pub(crate) fn poll_decrypt_webauthn(&mut self) {
        let Some(pending) = &self.decrypt.webauthn_derive_pending else {
            return;
        };
        let Some(result) = pending.lock().unwrap().take() else {
            return;
        };
        self.decrypt.webauthn_derive_pending = None;
        let passphrase = self.decrypt.webauthn_resume.take();
        match result {
            Ok(secret) => {
                let Some(passphrase) = passphrase else {
                    self.decrypt.status = OpStatus::Err("Decryption state was lost.".to_owned());
                    return;
                };
                let stealth = self.decrypt.stealth && self.decrypt.mode == DecryptMode::PrivateKey;
                let resolved = ResolvedDecryptTarget::Passphrase {
                    passphrase,
                    keyfile: None,
                    fido2_secret: None,
                    webauthn_secret: Some(secret),
                };
                self.run_decrypt_wasm(resolved, stealth);
            }
            Err(msg) => self.decrypt.status = OpStatus::Err(msg),
        }
    }

    /// Runs an already-resolved decrypt batch synchronously to completion.
    /// `target` is either built directly (None/Keyfile second factor, or no
    /// passphrase mode at all) or resumed after an async WebAuthn PRF
    /// derivation completed (see `poll_decrypt_webauthn`).
    #[cfg(target_arch = "wasm32")]
    fn run_decrypt_wasm(&mut self, target: ResolvedDecryptTarget, stealth: bool) {
        for entry in &mut self.decrypt.files {
            // No filesystem to auto-detect a `.fec` sidecar from in the
            // browser - see `maybe_repair_fec`'s docs.
            let result = decrypt_entry(
                &target,
                &entry.data,
                stealth,
                #[cfg(feature = "fec")]
                None,
                &|_, _| {},
            );
            entry.status = match result {
                Ok((plain, _audit_warning)) => {
                    let out_name = if entry.name.ends_with(".pqf") {
                        entry.name[..entry.name.len() - 4].to_owned()
                    } else {
                        entry.name.clone()
                    };
                    save_result(&out_name, &plain, None, false)
                }
                Err(e) => OpStatus::Err(e.to_string()),
            };
        }
        if self.settings.auto_clear
            && self
                .decrypt
                .files
                .iter()
                .all(|e| matches!(e.status, OpStatus::Ok(_)))
        {
            self.decrypt.privkey.clear();
            self.decrypt.files.clear();
            self.decrypt.passphrase.zeroize();
            self.decrypt.v10_passphrase.zeroize();
            self.decrypt.factor.wipe_secrets();
        }
    }

    /// Validates the current mode's inputs and builds the `DecryptTarget` for
    /// the batch, without touching any hardware beyond what's already loaded.
    fn build_decrypt_target(&self) -> Result<DecryptTarget, String> {
        match self.decrypt.mode {
            DecryptMode::PrivateKey => {
                let priv_pem = self
                    .decrypt
                    .privkey
                    .as_str()
                    .map(|s| Zeroizing::new(s.to_owned()))
                    .ok_or_else(|| "Load a private key first.".to_owned())?;
                // Copied here; `handle_decrypt_batch` zeroizes the field itself.
                let unlock_passphrase =
                    (!self.decrypt.passphrase.is_empty()).then(|| self.decrypt.passphrase.clone());
                Ok(DecryptTarget::PrivateKey {
                    priv_pem,
                    unlock_passphrase,
                })
            }
            DecryptMode::Passphrase => {
                if self.decrypt.v10_passphrase.is_empty() {
                    return Err("Enter the passphrase.".to_owned());
                }
                Ok(DecryptTarget::Passphrase {
                    passphrase: self.decrypt.v10_passphrase.clone(),
                    factors: self.decrypt.factor.inputs(false)?,
                })
            }
        }
    }

    pub(crate) fn show_decrypt(&mut self, ui: &mut egui::Ui, dark: bool) {
        if tab_heading_help(ui, "Decrypt / Rekey", dark) {
            self.help_modal_open = Some(Tab::Decrypt);
        }
        ui.label(
            RichText::new(
                "Decrypt .pqf files with your private key, or use Rekey / Add Recipient to \
                 transfer or extend access to a ciphertext without decrypting the payload.",
            )
            .size(13.0)
            .color(c_subtext(dark)),
        );
        ui.add_space(10.0);

        // Rekey and Add Recipient are rare, specialized operations (transfer or extend
        // ciphertext access without decrypting), so they're secondary links off the main
        // Decrypt flow rather than equally-weighted peer tabs — first-time users land
        // straight on the common path.
        match self.decrypt.sub_tab {
            DecryptSubTab::Decrypt => {
                self.show_decrypt_section(ui, dark);
                self.show_secondary_op_prompt(ui, dark);
            }
            DecryptSubTab::Rekey => {
                self.show_back_to_decrypt_link(ui, dark);
                self.show_reencap_section(ui, dark, ReencapOp::Rekey);
            }
            DecryptSubTab::AddRecipient => {
                self.show_back_to_decrypt_link(ui, dark);
                self.show_reencap_section(ui, dark, ReencapOp::AddRecipient);
            }
        }
    }

    fn show_secondary_op_prompt(&mut self, ui: &mut egui::Ui, dark: bool) {
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Need to transfer this file to a new recipient, or add one, ")
                    .size(12.0)
                    .color(c_subtext(dark)),
            );
            ui.label(
                RichText::new("without decrypting it?")
                    .size(12.0)
                    .color(c_subtext(dark)),
            );
            if ui
                .add(
                    egui::Label::new(
                        RichText::new("Rekey instead ->")
                            .size(12.0)
                            .color(c_accent(dark))
                            .underline(),
                    )
                    .sense(egui::Sense::click()),
                )
                .clicked()
            {
                self.decrypt.sub_tab = DecryptSubTab::Rekey;
            }
            ui.label(RichText::new("·").size(12.0).color(c_subtext(dark)));
            if ui
                .add(
                    egui::Label::new(
                        RichText::new("Add a recipient ->")
                            .size(12.0)
                            .color(c_accent(dark))
                            .underline(),
                    )
                    .sense(egui::Sense::click()),
                )
                .clicked()
            {
                self.decrypt.sub_tab = DecryptSubTab::AddRecipient;
            }
        });
    }

    fn show_back_to_decrypt_link(&mut self, ui: &mut egui::Ui, dark: bool) {
        if ui
            .add(
                egui::Label::new(
                    RichText::new("<- Back to Decrypt")
                        .size(12.5)
                        .color(c_accent(dark))
                        .underline(),
                )
                .sense(egui::Sense::click()),
            )
            .clicked()
        {
            self.decrypt.sub_tab = DecryptSubTab::Decrypt;
        }
        ui.add_space(6.0);
    }

    fn show_decrypt_section(&mut self, ui: &mut egui::Ui, dark: bool) {
        ui.add_space(4.0);

        #[cfg(not(target_arch = "wasm32"))]
        let job_running = self.decrypt.batch_job.is_some();
        #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
        let job_running = self.decrypt.webauthn_derive_pending.is_some();
        #[cfg(all(target_arch = "wasm32", not(feature = "webauthn-prf")))]
        let job_running = false;

        seg_tabs(
            ui,
            &mut self.decrypt.mode,
            &[
                ("Private Key", DecryptMode::PrivateKey),
                ("Passphrase", DecryptMode::Passphrase),
            ],
            dark,
        );

        match self.decrypt.mode {
            DecryptMode::PrivateKey => {
                // ── Private key ───────────────────────────────────────────
                section_label(ui, "PRIVATE KEY", dark);
                card(ui, c_card(dark), c_surface1(dark), |ui| {
                    file_row(
                        ui,
                        "Private key (.pem)",
                        &mut self.decrypt.privkey,
                        "PEM",
                        &["pem"],
                        dark,
                    );
                });
                ui.add_space(14.0);

                // Show passphrase field only when the loaded key is encrypted.
                let key_is_encrypted = self
                    .decrypt
                    .privkey
                    .as_str()
                    .map(keygen::is_encrypted_key)
                    .unwrap_or(false);
                if key_is_encrypted {
                    section_label(ui, "PASSPHRASE", dark);
                    card(ui, c_card(dark), c_surface1(dark), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut *self.decrypt.passphrase)
                                .hint_text("Enter passphrase for private key…")
                                .password(true)
                                .desired_width(f32::INFINITY),
                        );
                    });
                    ui.add_space(14.0);
                } else if self.decrypt.privkey.loaded() {
                    self.decrypt.passphrase.zeroize();
                }

                // ── Options ─────────────────────────────────────────────
                card(ui, c_card(dark), c_surface1(dark), |ui| {
                    ui.horizontal(|ui| {
                        ui.add_enabled(
                            !job_running,
                            egui::Checkbox::new(&mut self.decrypt.stealth, ""),
                        );
                        ui.label(
                            RichText::new("Stealth mode (file has no magic bytes / .pqf header)")
                                .size(13.0)
                                .color(c_text(dark)),
                        )
                        .on_hover_text(
                            "Check this if the file(s) were encrypted with Stealth mode on the \
                             Encrypt tab. Such files have no .pqf magic or version byte, so pqfile \
                             cannot auto-detect them - you must say so yourself.",
                        );
                    });
                });
                ui.add_space(14.0);
            }
            DecryptMode::Passphrase => {
                section_label(ui, "PASSPHRASE", dark);
                card(ui, c_card(dark), c_surface1(dark), |ui| {
                    ui.add_enabled(
                        !job_running,
                        egui::TextEdit::singleline(&mut *self.decrypt.v10_passphrase)
                            .hint_text("Enter passphrase…")
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.label(
                    RichText::new(
                        "For files written with encrypt --passphrase (v10 format, no key pair).",
                    )
                    .size(11.5)
                    .color(c_subtext(dark)),
                );
                ui.add_space(14.0);

                self.show_second_factor_card(ui, dark, job_running, false);
                ui.add_space(14.0);
            }
        }

        // ── Files to decrypt ──────────────────────────────────────────────────
        section_label(ui, "FILES TO DECRYPT", dark);
        let mut to_remove: Option<usize> = None;
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            ui.horizontal(|ui| {
                if self.decrypt.files.is_empty() {
                    ui.label(
                        RichText::new("No files added. Browse or drag and drop .pqf files")
                            .size(13.0)
                            .color(c_overlay(dark)),
                    );
                } else {
                    let n = self.decrypt.files.len();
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
                        pick_pqf_files(std::sync::Arc::clone(&self.decrypt.batch_pending));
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
                            .on_hover_text("Recursively add every .pqf file inside a folder")
                            .clicked()
                    {
                        pick_folder_pqf(std::sync::Arc::clone(&self.decrypt.batch_pending));
                    }
                    if !job_running
                        && !self.decrypt.files.is_empty()
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Clear all").size(12.0).color(c_subtext(dark)),
                                )
                                .fill(Color32::TRANSPARENT),
                            )
                            .clicked()
                    {
                        self.decrypt.files.clear();
                        self.decrypt.batch_summary = None;
                    }
                });
            });

            // Recent .pqf files when the list is empty (native only).
            #[cfg(not(target_arch = "wasm32"))]
            if self.decrypt.files.is_empty()
                && !job_running
                && !self.recent_decrypt_files.is_empty()
            {
                ui.add_space(6.0);
                ui.label(RichText::new("Recent:").size(11.5).color(c_subtext(dark)));
                let mut to_add: Option<std::path::PathBuf> = None;
                for path_str in self.recent_decrypt_files.iter().take(5) {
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
                        self.decrypt.files.push(crate::types::MultiFileEntry {
                            name,
                            data,
                            path: Some(p),
                            status: crate::types::OpStatus::None,
                        });
                    }
                }
            }

            if !self.decrypt.files.is_empty() {
                ui.add_space(6.0);
                scrollable_list(ui, "decrypt_files", 154.0, c_card(dark), |ui| {
                    for (i, entry) in self.decrypt.files.iter().enumerate() {
                        let mut remove = false;
                        let w = ui.available_width();
                        ui.allocate_ui(egui::vec2(w, 22.0), |ui| {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if !job_running {
                                        remove = ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("x")
                                                        .size(11.0)
                                                        .color(c_overlay(dark)),
                                                )
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE),
                                            )
                                            .clicked();
                                    }
                                    match &entry.status {
                                        OpStatus::None => {}
                                        OpStatus::Ok(_) => {
                                            ui.label(
                                                RichText::new("OK").size(12.0).color(c_green(dark)),
                                            );
                                        }
                                        OpStatus::Err(m) => {
                                            let display: String = m.chars().take(32).collect();
                                            ui.label(
                                                RichText::new(display)
                                                    .size(12.0)
                                                    .color(c_red(dark)),
                                            );
                                        }
                                    }
                                    ui.with_layout(
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&entry.name)
                                                        .size(13.0)
                                                        .color(c_text(dark)),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&entry.name);
                                        },
                                    );
                                },
                            );
                        });
                        if remove && to_remove.is_none() {
                            to_remove = Some(i);
                        }
                    }
                });
            }
        });

        if let Some(i) = to_remove {
            self.decrypt.files.remove(i);
        }
        ui.add_space(14.0);

        // ── Decrypt All button ────────────────────────────────────────────────
        let n = self.decrypt.files.len();
        let mode_ready = match self.decrypt.mode {
            DecryptMode::PrivateKey => self.decrypt.privkey.loaded(),
            DecryptMode::Passphrase => !self.decrypt.v10_passphrase.is_empty(),
        };
        let ready = mode_ready && n > 0 && !job_running;
        let btn_label = if n == 0 {
            "🔓  Decrypt All".to_owned()
        } else {
            format!("🔓  Decrypt All ({n})")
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
                self.handle_decrypt_batch(ui.ctx());
            }
            if job_running {
                ui.add(egui::Spinner::new().size(20.0).color(c_accent(dark)));
            }
        });

        if !ready && !job_running {
            ui.add_space(4.0);
            ui.label(
                RichText::new("Load a private key and add at least one .pqf file to continue.")
                    .size(12.0)
                    .color(c_overlay(dark)),
            );
        }

        // ── Progress bar while running ────────────────────────────────────────
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(job) = &self.decrypt.batch_job {
            if let Ok(g) = job.try_lock() {
                let fraction = if g.total > 0 {
                    g.done as f32 / g.total as f32
                } else {
                    0.0
                };
                ui.add_space(10.0);
                ui.add(egui::ProgressBar::new(fraction).animate(true));
                if g.current_file_bytes_done > 0 {
                    ui.add_space(2.0);
                    let mib = g.current_file_bytes_done as f32 / (1024.0 * 1024.0);
                    // Show indeterminate bar (total is unknown for decrypt); display byte count.
                    ui.add(
                        egui::ProgressBar::new(0.0)
                            .text(format!("{mib:.1} MiB"))
                            .animate(true),
                    );
                }
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Decrypting… {}/{}", g.done, g.total))
                        .size(12.0)
                        .color(c_subtext(dark)),
                );
            }
        }

        // Batch operation summary
        if let Some(summary) = self.decrypt.batch_summary.clone() {
            show_status(ui, &summary, dark);
        }

        show_status(ui, &self.decrypt.status, dark);
    }

    // ── Rekey / Add Recipient ─────────────────────────────────────────────

    fn show_reencap_section(&mut self, ui: &mut egui::Ui, dark: bool, op: ReencapOp) {
        let text = op.text();
        ui.add_space(4.0);
        section_label(ui, text.heading, dark);
        ui.label(
            RichText::new(text.description)
                .size(12.0)
                .color(c_subtext(dark)),
        );
        ui.add_space(6.0);
        let state = self.reencap_state(op);
        let mut pp_submitted = false;
        card(ui, c_card(dark), c_surface1(dark), |ui| {
            file_row(
                ui,
                text.privkey_label,
                &mut state.privkey,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            pp_submitted = passphrase_row(
                ui,
                text.passphrase_label,
                &mut state.passphrase,
                &mut state.passphrase_visible,
                "Leave empty for an unencrypted key",
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                "New recipient public key",
                &mut state.new_pubkey,
                "PEM",
                &["pem"],
                dark,
            );
            ui.add_space(4.0);
            file_row(
                ui,
                text.input_label,
                &mut state.input,
                "PQF",
                &["pqf"],
                dark,
            );
        });
        ui.add_space(8.0);

        let ready = state.privkey.loaded() && state.new_pubkey.loaded() && state.input.loaded();
        crate::widgets::action_button(ui, text.button, 160.0, ready, pp_submitted, dark, || {
            self.do_reencap(op);
        });

        show_status(ui, &self.reencap_state(op).status, dark);
    }

    fn reencap_state(&mut self, op: ReencapOp) -> &mut ReencapState {
        match op {
            ReencapOp::Rekey => &mut self.decrypt.rekey,
            ReencapOp::AddRecipient => &mut self.decrypt.add_recipient,
        }
    }

    pub(crate) fn do_reencap(&mut self, op: ReencapOp) {
        let text = op.text();
        #[cfg(not(target_arch = "wasm32"))]
        let output_dir = self.settings.output_dir.clone();
        let confirm_overwrite = self.settings.confirm_overwrite;
        let state = self.reencap_state(op);
        let Some(old_priv) = state.privkey.as_str().map(str::to_owned) else {
            state.status = OpStatus::Err(text.missing_privkey.to_owned());
            return;
        };
        let new_pub = match state
            .new_pubkey
            .recipient_pem("Load the new recipient public key first.")
        {
            Ok(s) => s,
            Err(e) => {
                state.status = OpStatus::Err(e);
                return;
            }
        };
        let Some(data) = state.input.data.clone() else {
            state.status = OpStatus::Err(text.missing_input.to_owned());
            return;
        };
        let passphrase = crate::widgets::take_passphrase(&mut state.passphrase);
        let passphrase = passphrase.as_deref().map(String::as_str);

        let mut output = Vec::new();
        let mut reader = Cursor::new(&data);
        let result = match op {
            ReencapOp::Rekey => {
                rekey::rekey_stream(&old_priv, &new_pub, &mut reader, &mut output, passphrase)
            }
            ReencapOp::AddRecipient => add_recipient::add_recipient_stream(
                &old_priv,
                &new_pub,
                &mut reader,
                &mut output,
                passphrase,
            )
            .map(|_info| ()),
        };
        state.status = match result {
            Ok(()) => {
                let out_name = state.input.name.clone();
                #[cfg(not(target_arch = "wasm32"))]
                let native_path = Some(crate::widgets::resolve_sibling_output_path(
                    state.input.path.as_deref(),
                    &out_name,
                    &output_dir,
                    |p| p.to_path_buf(),
                ));
                #[cfg(target_arch = "wasm32")]
                let native_path: Option<PathBuf> = None;
                save_result(&out_name, &output, native_path, confirm_overwrite)
            }
            Err(e) => OpStatus::Err(e.to_string()),
        };
    }
}

/// Which of the two re-encapsulation sub-sections is being shown or run.
#[derive(Clone, Copy)]
pub(crate) enum ReencapOp {
    Rekey,
    AddRecipient,
}

/// The per-operation wording of a re-encapsulation sub-section.
struct ReencapText {
    heading: &'static str,
    description: &'static str,
    privkey_label: &'static str,
    passphrase_label: &'static str,
    input_label: &'static str,
    button: &'static str,
    missing_privkey: &'static str,
    missing_input: &'static str,
}

impl ReencapOp {
    fn text(self) -> ReencapText {
        match self {
            ReencapOp::Rekey => ReencapText {
                heading: "REKEY FILE",
                description: "Transfer a .pqf file to a new recipient without decrypting the \
                              payload. The session key is decapsulated with the old private \
                              key and re-encapsulated for the new recipient. The encrypted \
                              content is untouched.",
                privkey_label: "Old private key (for decapsulation)",
                passphrase_label: "Old key passphrase:",
                input_label: "Encrypted file to rekey (.pqf)",
                button: "🔄  Rekey File",
                missing_privkey: "Load the old private key first.",
                missing_input: "Choose the .pqf file to rekey first.",
            },
            ReencapOp::AddRecipient => ReencapText {
                heading: "ADD RECIPIENT",
                description: "Add a new recipient to a v4/v7/v8 multi-recipient .pqf file \
                              without re-encrypting the payload. The session key is \
                              recovered with an existing recipient's private key and \
                              re-encapsulated for the new recipient. The encrypted content \
                              is untouched.",
                privkey_label: "Existing recipient's private key (for decapsulation)",
                passphrase_label: "Existing key passphrase:",
                input_label: "Encrypted file to add a recipient to (.pqf)",
                button: "➕  Add Recipient",
                missing_privkey: "Load an existing recipient's private key first.",
                missing_input: "Choose the .pqf file to add a recipient to first.",
            },
        }
    }
}
