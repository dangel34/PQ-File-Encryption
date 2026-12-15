mod app;
#[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
mod audit_log;
mod colors;
mod command_palette;
#[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
mod fido2;
// Enrollment-file hex format, shared with pqfile-cli; only the FIDO2 and
// WebAuthn second factors read or write enrollment files.
#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "fido2"),
    feature = "webauthn-prf"
))]
#[path = "../../pqfile-cli/src/hex_lines.rs"]
mod hex_lines;
mod pq_policy;
mod tabs;
mod theme;
mod toast;
mod types;
#[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
mod update_check;
#[cfg(feature = "webauthn-prf")]
mod webauthn;
mod widgets;

pub use app::PqfileApp;

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

pub(crate) const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    pub(crate) fn hide_loader();
}

// ── WASM entry ────────────────────────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsValue> {
    use wasm_bindgen::JsCast as _;

    // Route Rust panics to the browser console for easier debugging.
    console_error_panic_hook::set_once();

    let canvas = web_sys::window()
        .ok_or_else(|| JsValue::from_str("no window"))?
        .document()
        .ok_or_else(|| JsValue::from_str("no document"))?
        .get_element_by_id("pqfile_canvas")
        .ok_or_else(|| JsValue::from_str("canvas element not found"))?
        .dyn_into::<web_sys::HtmlCanvasElement>()?;
    wasm_bindgen_futures::spawn_local(async move {
        if let Err(e) = eframe::WebRunner::new()
            .start(
                canvas,
                eframe::WebOptions::default(),
                Box::new(|cc| Ok(Box::new(PqfileApp::new(cc)))),
            )
            .await
        {
            web_sys::console::error_1(&e);
        }
    });
    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use crate::app::PqfileApp;
    use crate::types::{
        DecryptMode, EncryptMode, FileInput, MultiFileEntry, OpStatus, SecondFactorMode, Settings,
        Tab,
    };
    use eframe::egui;
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn test_ctx() -> egui::Context {
        egui::Context::default()
    }

    /// Spin-wait until all background encrypt/decrypt jobs have completed and
    /// their results have been drained back into app state.
    fn flush_jobs(app: &mut PqfileApp) {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            app.poll_files();
            let done = {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    app.encrypt.job.is_none() && app.decrypt.batch_job.is_none()
                }
                #[cfg(target_arch = "wasm32")]
                {
                    true
                }
            };
            if done {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "background job timed out in test"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn loaded_input(name: &str, data: Vec<u8>, path: Option<PathBuf>) -> FileInput {
        FileInput {
            name: name.to_owned(),
            data: Some(data),
            path,
            pending: Default::default(),
        }
    }

    fn file_entry(name: &str, data: Vec<u8>, path: Option<PathBuf>) -> MultiFileEntry {
        MultiFileEntry {
            name: name.to_owned(),
            data,
            path,
            status: OpStatus::None,
        }
    }

    /// Issues a certificate for `subject_pem` under `ca_sk_pem`, valid from
    /// now for one day. Used by the cert-as-GUI-recipient test suite below.
    fn issue_test_cert(ca_sk_pem: &str, subject_pem: &str, label: &str, allowed_use: u8) -> String {
        let now = crate::types::current_unix_secs();
        pqfile::cert::issue_cert(
            ca_sk_pem,
            None,
            subject_pem,
            label,
            now,
            now + 86_400,
            allowed_use,
        )
        .unwrap()
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn keygen_empty_dir_sets_error() {
        let mut app = PqfileApp::default();
        app.handle_keygen();
        assert!(matches!(app.keygen.status, OpStatus::Err(_)));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn keygen_valid_dir_saves_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = PqfileApp::default();
        app.settings.output_dir = tmp.path().to_string_lossy().into_owned();
        app.handle_keygen();
        assert!(matches!(app.keygen.status, OpStatus::Ok(_)));
        assert!(tmp.path().join("pubkey.pem").exists());
        assert!(tmp.path().join("privkey.pem").exists());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn keygen_confirm_overwrite_blocks_existing_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = PqfileApp::default();
        app.settings.output_dir = tmp.path().to_string_lossy().into_owned();
        app.handle_keygen();
        assert!(
            matches!(app.keygen.status, OpStatus::Ok(_)),
            "first keygen should succeed"
        );

        app.settings.confirm_overwrite = true;
        app.handle_keygen();
        assert!(
            matches!(app.keygen.status, OpStatus::Err(_)),
            "second keygen should fail when confirm_overwrite is set"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn keygen_without_confirm_overwrite_replaces_existing_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = PqfileApp::default();
        app.settings.output_dir = tmp.path().to_string_lossy().into_owned();
        app.handle_keygen();
        assert!(
            matches!(app.keygen.status, OpStatus::Ok(_)),
            "first keygen should succeed"
        );

        app.handle_keygen();
        assert!(
            matches!(app.keygen.status, OpStatus::Ok(_)),
            "second keygen should succeed when confirm_overwrite is off"
        );
    }

    #[test]
    fn encrypt_all_no_pubkey_is_noop() {
        let mut app = PqfileApp::default();
        app.encrypt
            .files
            .push(file_entry("test.txt", b"hello".to_vec(), None));
        app.handle_encrypt_all(&test_ctx()); // no pubkey loaded; should return early without panicking
        assert!(
            matches!(app.encrypt.files[0].status, OpStatus::None),
            "status should remain None"
        );
    }

    #[test]
    fn decrypt_missing_inputs_sets_error() {
        let mut app = PqfileApp::default();
        app.handle_decrypt_batch(&test_ctx());
        assert!(matches!(app.decrypt.status, OpStatus::Err(_)));
    }

    #[test]
    fn encrypt_bad_key_sets_error() {
        let mut app = PqfileApp::default();
        app.encrypt.pubkey = loaded_input("bad.pem", b"not a valid key".to_vec(), None);
        app.encrypt
            .files
            .push(file_entry("test.txt", b"hello".to_vec(), None));
        app.poll_files(); // promote staging slot to recipients list
        app.handle_encrypt_all(&test_ctx());
        flush_jobs(&mut app);
        assert!(matches!(app.encrypt.files[0].status, OpStatus::Err(_)));
    }

    #[test]
    fn decrypt_bad_key_sets_error() {
        let mut app = PqfileApp::default();
        app.decrypt.privkey = loaded_input("bad.pem", b"not a valid key".to_vec(), None);
        app.decrypt
            .files
            .push(file_entry("test.pqf", b"garbage".to_vec(), None));
        app.handle_decrypt_batch(&test_ctx());
        flush_jobs(&mut app);
        assert!(matches!(app.decrypt.files[0].status, OpStatus::Err(_)));
    }

    #[test]
    fn revoked_recipient_key_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (pub_pem, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let pub_path = tmp.path().join("bob.pub.pem");
        std::fs::write(&pub_path, &pub_pem).unwrap();
        pqfile::revoke::revoke_key(&pub_path, "compromised").unwrap();

        // Encrypt tab: the staged key is not promoted to a recipient.
        let mut app = PqfileApp::default();
        app.encrypt.pubkey = loaded_input(
            "bob.pub.pem",
            pub_pem.as_bytes().to_vec(),
            Some(pub_path.clone()),
        );
        app.poll_files();
        assert!(app.encrypt.recipients.is_empty());
        assert!(matches!(app.encrypt.recipient_error, OpStatus::Err(_)));

        // Single-recipient helper used by the other tabs.
        let input = loaded_input("bob.pub.pem", pub_pem.as_bytes().to_vec(), Some(pub_path));
        assert!(input.recipient_pem("missing").is_err());
        let no_path = loaded_input("bob.pub.pem", pub_pem.as_bytes().to_vec(), None);
        assert_eq!(no_path.recipient_pem("missing").unwrap(), pub_pem);
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let (pub_pem, priv_pem) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let plaintext = b"roundtrip test data".to_vec();

        // Encrypt
        let plain_path = tmp.path().join("input.txt");
        std::fs::write(&plain_path, &plaintext).unwrap();

        let mut app = PqfileApp::default();
        app.encrypt.pubkey = loaded_input("pubkey.pem", pub_pem.as_bytes().to_vec(), None);
        app.encrypt
            .files
            .push(file_entry("input.txt", plaintext.clone(), Some(plain_path)));
        app.poll_files(); // promote staging slot to recipients list
        app.handle_encrypt_all(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.encrypt.files[0].status, OpStatus::Ok(_)),
            "encryption failed"
        );

        // Decrypt
        let pqf_path = tmp.path().join("input.txt.pqf");
        let pqf_data = std::fs::read(&pqf_path).unwrap();

        app.decrypt.privkey = loaded_input("privkey.pem", priv_pem.as_bytes().to_vec(), None);
        app.decrypt
            .files
            .push(file_entry("input.txt.pqf", pqf_data, Some(pqf_path)));
        app.handle_decrypt_batch(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.decrypt.files[0].status, OpStatus::Ok(_)),
            "decryption failed"
        );

        let decrypted = std::fs::read(tmp.path().join("input.txt")).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[cfg(feature = "audit")]
    #[test]
    fn encrypt_decrypt_with_audit_log_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let (pub_pem, priv_pem) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let signer = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let plaintext = b"audited via the GUI".to_vec();

        let signing_key_path = tmp.path().join("sign_privkey.pem");
        std::fs::write(&signing_key_path, &signer.sk_pem).unwrap();
        let auditor_pubkey_path = tmp.path().join("pubkey.pem");
        std::fs::write(&auditor_pubkey_path, &pub_pem).unwrap();
        let audit_log_path = tmp.path().join("audit.log");

        let plain_path = tmp.path().join("input.txt");
        std::fs::write(&plain_path, &plaintext).unwrap();

        let mut app = PqfileApp::default();
        app.settings.audit_log_path = audit_log_path.to_string_lossy().into_owned();
        app.settings.audit_key_path = signing_key_path.to_string_lossy().into_owned();
        app.settings.audit_recipient_path = auditor_pubkey_path.to_string_lossy().into_owned();

        app.encrypt.pubkey = loaded_input("pubkey.pem", pub_pem.as_bytes().to_vec(), None);
        app.encrypt
            .files
            .push(file_entry("input.txt", plaintext.clone(), Some(plain_path)));
        app.poll_files();
        app.handle_encrypt_all(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.encrypt.files[0].status, OpStatus::Ok(_)),
            "encryption failed"
        );

        let pqf_path = tmp.path().join("input.txt.pqf");
        let pqf_data = std::fs::read(&pqf_path).unwrap();
        app.decrypt.privkey = loaded_input("privkey.pem", priv_pem.as_bytes().to_vec(), None);
        app.decrypt
            .files
            .push(file_entry("input.txt.pqf", pqf_data, Some(pqf_path)));
        app.handle_decrypt_batch(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.decrypt.files[0].status, OpStatus::Ok(_)),
            "decryption failed"
        );

        assert!(audit_log_path.exists(), "audit log was not written");
        let mut log_file = std::fs::File::open(&audit_log_path).unwrap();
        let (records, _tip) =
            pqfile::audit::verify_log(&mut log_file, &signer.vk_pem, &priv_pem, None, None)
                .unwrap();
        assert_eq!(
            records.len(),
            2,
            "expected one encrypt and one decrypt record"
        );
        assert_eq!(records[0].command, "encrypt");
        assert_eq!(records[1].command, "decrypt");
    }

    #[test]
    fn encrypt_decrypt_passphrase_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let plaintext = b"v10 passphrase roundtrip".to_vec();
        let plain_path = tmp.path().join("secret.txt");
        std::fs::write(&plain_path, &plaintext).unwrap();

        let mut app = PqfileApp::default();
        app.encrypt.mode = EncryptMode::Passphrase;
        app.encrypt.passphrase = zeroize::Zeroizing::new("hunter2".to_owned());
        app.encrypt.passphrase_confirm = zeroize::Zeroizing::new("hunter2".to_owned());
        app.encrypt.files.push(file_entry(
            "secret.txt",
            plaintext.clone(),
            Some(plain_path),
        ));
        app.handle_encrypt_all(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.encrypt.files[0].status, OpStatus::Ok(_)),
            "encryption failed: {:?}",
            app.encrypt.files[0].status
        );

        let pqf_path = tmp.path().join("secret.txt.pqf");
        let pqf_data = std::fs::read(&pqf_path).unwrap();

        app.decrypt.mode = DecryptMode::Passphrase;
        app.decrypt.v10_passphrase = zeroize::Zeroizing::new("hunter2".to_owned());
        app.decrypt
            .files
            .push(file_entry("secret.txt.pqf", pqf_data, Some(pqf_path)));
        app.handle_decrypt_batch(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.decrypt.files[0].status, OpStatus::Ok(_)),
            "decryption failed: {:?}",
            app.decrypt.files[0].status
        );

        let decrypted = std::fs::read(tmp.path().join("secret.txt")).unwrap();
        assert_eq!(decrypted, plaintext);
        // Starting each batch consumed its passphrase fields.
        assert!(app.encrypt.passphrase.is_empty());
        assert!(app.encrypt.passphrase_confirm.is_empty());
        assert!(app.decrypt.v10_passphrase.is_empty());
    }

    #[test]
    fn second_factor_inputs_validate_per_side() {
        let mut factor = crate::tabs::second_factor::SecondFactorState::default();
        assert!(factor.inputs(true).unwrap().keyfile.is_none());
        factor.mode = SecondFactorMode::Keyfile;
        assert_eq!(factor.inputs(true).err().unwrap(), "Choose a keyfile.");
        assert_eq!(
            factor.inputs(false).err().unwrap(),
            "Choose the keyfile used at encryption time."
        );
        factor.keyfile = loaded_input("k.bin", b"key bytes".to_vec(), None);
        let inputs = factor.inputs(false).unwrap();
        assert_eq!(
            inputs.keyfile.as_deref().map(Vec::as_slice),
            Some(&b"key bytes"[..])
        );
        let (keyfile, fido2_secret) = inputs.resolve().unwrap();
        assert!(keyfile.is_some() && fido2_secret.is_none());
    }

    #[test]
    fn single_shot_ops_zeroize_passphrase_on_failure() {
        // Garbage key material: each operation fails, but must still wipe
        // the passphrase it was handed.
        let mut app = PqfileApp::default();
        app.sign.sk = loaded_input("sk.pem", b"not a key".to_vec(), None);
        app.sign.input_file = loaded_input("msg.txt", b"hello".to_vec(), None);
        *app.sign.sk_passphrase = "pw".to_owned();
        app.do_sign_file();
        assert!(matches!(app.sign.status, OpStatus::Err(_)));
        assert!(app.sign.sk_passphrase.is_empty());

        let rekey = &mut app.decrypt.rekey;
        rekey.privkey = loaded_input("old.pem", b"not a key".to_vec(), None);
        rekey.new_pubkey = loaded_input("new.pem", b"not a key".to_vec(), None);
        rekey.input = loaded_input("f.pqf", b"not a pqf".to_vec(), None);
        *rekey.passphrase = "pw".to_owned();
        app.do_reencap(crate::tabs::decrypt::ReencapOp::Rekey);
        assert!(matches!(app.decrypt.rekey.status, OpStatus::Err(_)));
        assert!(app.decrypt.rekey.passphrase.is_empty());
    }

    #[test]
    fn encrypt_decrypt_passphrase_keyfile_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let plaintext = b"v10 keyfile second factor roundtrip".to_vec();
        let plain_path = tmp.path().join("secret.txt");
        std::fs::write(&plain_path, &plaintext).unwrap();
        let keyfile_bytes = b"the shared keyfile".to_vec();

        let mut app = PqfileApp::default();
        app.encrypt.mode = EncryptMode::Passphrase;
        app.encrypt.passphrase = zeroize::Zeroizing::new("hunter2".to_owned());
        app.encrypt.passphrase_confirm = zeroize::Zeroizing::new("hunter2".to_owned());
        app.encrypt.factor.mode = SecondFactorMode::Keyfile;
        app.encrypt.factor.keyfile = loaded_input("keyfile.bin", keyfile_bytes.clone(), None);
        app.encrypt.files.push(file_entry(
            "secret.txt",
            plaintext.clone(),
            Some(plain_path),
        ));
        app.handle_encrypt_all(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.encrypt.files[0].status, OpStatus::Ok(_)),
            "encryption failed: {:?}",
            app.encrypt.files[0].status
        );

        let pqf_path = tmp.path().join("secret.txt.pqf");
        let pqf_data = std::fs::read(&pqf_path).unwrap();

        // Wrong keyfile must fail.
        let mut wrong = PqfileApp::default();
        wrong.decrypt.mode = DecryptMode::Passphrase;
        wrong.decrypt.v10_passphrase = zeroize::Zeroizing::new("hunter2".to_owned());
        wrong.decrypt.factor.mode = SecondFactorMode::Keyfile;
        wrong.decrypt.factor.keyfile = loaded_input("wrong.bin", b"wrong keyfile".to_vec(), None);
        wrong
            .decrypt
            .files
            .push(file_entry("secret.txt.pqf", pqf_data.clone(), None));
        wrong.handle_decrypt_batch(&test_ctx());
        flush_jobs(&mut wrong);
        assert!(
            matches!(wrong.decrypt.files[0].status, OpStatus::Err(_)),
            "decryption with the wrong keyfile must fail"
        );

        // Correct keyfile must succeed.
        app.decrypt.mode = DecryptMode::Passphrase;
        app.decrypt.v10_passphrase = zeroize::Zeroizing::new("hunter2".to_owned());
        app.decrypt.factor.mode = SecondFactorMode::Keyfile;
        app.decrypt.factor.keyfile = loaded_input("keyfile.bin", keyfile_bytes, None);
        app.decrypt
            .files
            .push(file_entry("secret.txt.pqf", pqf_data, Some(pqf_path)));
        app.handle_decrypt_batch(&test_ctx());
        flush_jobs(&mut app);
        assert!(
            matches!(app.decrypt.files[0].status, OpStatus::Ok(_)),
            "decryption failed: {:?}",
            app.decrypt.files[0].status
        );

        let decrypted = std::fs::read(tmp.path().join("secret.txt")).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn encrypt_passphrase_mismatch_returns_error() {
        let mut app = PqfileApp::default();
        app.encrypt.mode = EncryptMode::Passphrase;
        app.encrypt.passphrase = zeroize::Zeroizing::new("hunter2".to_owned());
        app.encrypt.passphrase_confirm = zeroize::Zeroizing::new("different".to_owned());
        app.encrypt
            .files
            .push(file_entry("secret.txt", b"data".to_vec(), None));
        app.handle_encrypt_all(&test_ctx());
        assert!(
            matches!(app.encrypt.batch_summary, Some(OpStatus::Err(_))),
            "mismatched passphrases must be rejected before any job starts"
        );
        assert!(
            matches!(app.encrypt.files[0].status, OpStatus::None),
            "no encryption should have been attempted"
        );
    }

    #[test]
    fn encrypt_all_multi_file_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let (pub_pem, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();

        let mut app = PqfileApp::default();
        app.encrypt.pubkey = loaded_input("pubkey.pem", pub_pem.as_bytes().to_vec(), None);

        for name in ["a.txt", "b.txt", "c.txt"] {
            let path = tmp.path().join(name);
            std::fs::write(&path, name.as_bytes()).unwrap();
            app.encrypt
                .files
                .push(file_entry(name, name.as_bytes().to_vec(), Some(path)));
        }

        app.poll_files(); // promote staging slot to recipients list
        app.handle_encrypt_all(&test_ctx());
        flush_jobs(&mut app);

        for entry in &app.encrypt.files {
            assert!(
                matches!(entry.status, OpStatus::Ok(_)),
                "{} failed: {:?}",
                entry.name,
                if let OpStatus::Err(e) = &entry.status {
                    e.as_str()
                } else {
                    ""
                }
            );
            assert!(tmp.path().join(format!("{}.pqf", entry.name)).exists());
        }
    }

    // ── Settings persistence ───────────────────────────────────────────────

    struct MockStorage(HashMap<String, String>);

    impl eframe::Storage for MockStorage {
        fn get_string(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
        fn set_string(&mut self, key: &str, value: String) {
            self.0.insert(key.to_owned(), value);
        }
        fn remove_string(&mut self, key: &str) {
            self.0.remove(key);
        }
        fn flush(&mut self) {}
    }

    #[test]
    fn settings_load_returns_defaults_when_storage_empty() {
        let storage = MockStorage(HashMap::new());
        let s = Settings::load(&storage);
        assert!(s.dark_mode, "dark_mode default should be true");
        assert!(!s.auto_clear, "auto_clear default should be false");
        #[cfg(not(target_arch = "wasm32"))]
        assert!(
            !s.confirm_overwrite,
            "confirm_overwrite default should be false"
        );
    }

    #[test]
    fn settings_load_reads_stored_values() {
        let mut map = HashMap::new();
        map.insert("dark_mode".to_owned(), "false".to_owned());
        map.insert("auto_clear".to_owned(), "true".to_owned());
        #[cfg(not(target_arch = "wasm32"))]
        map.insert("confirm_overwrite".to_owned(), "true".to_owned());
        let storage = MockStorage(map);
        let s = Settings::load(&storage);
        assert!(!s.dark_mode);
        assert!(s.auto_clear);
        #[cfg(not(target_arch = "wasm32"))]
        assert!(s.confirm_overwrite);
    }

    #[test]
    fn settings_load_ignores_invalid_values_and_uses_defaults() {
        let mut map = HashMap::new();
        map.insert("dark_mode".to_owned(), "not_a_bool".to_owned());
        map.insert("auto_clear".to_owned(), "1".to_owned()); // not valid bool::from_str
        let storage = MockStorage(map);
        let s = Settings::load(&storage);
        assert!(s.dark_mode); // falls back to default true
        assert!(!s.auto_clear); // falls back to default false
    }

    #[test]
    fn settings_save_then_load_roundtrip() {
        let mut storage = MockStorage(HashMap::new());
        let original = Settings {
            dark_mode: false,
            auto_clear: true,
            #[cfg(not(target_arch = "wasm32"))]
            confirm_overwrite: true,
            #[cfg(not(target_arch = "wasm32"))]
            output_dir: "/tmp/test_out".to_owned(),
            ..Settings::default()
        };
        original.save(&mut storage);
        let loaded = Settings::load(&storage);
        assert_eq!(loaded.dark_mode, original.dark_mode);
        assert_eq!(loaded.auto_clear, original.auto_clear);
        #[cfg(not(target_arch = "wasm32"))]
        assert_eq!(loaded.confirm_overwrite, original.confirm_overwrite);
        #[cfg(not(target_arch = "wasm32"))]
        assert_eq!(loaded.output_dir, original.output_dir);
    }

    // ── Drag-and-drop routing ──────────────────────────────────────────────

    #[test]
    fn drop_encrypt_tab_pem_goes_to_pubkey_slot() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Encrypt;
        app.route_drop("pubkey.pem".to_owned(), b"key-data".to_vec(), None);
        app.encrypt.pubkey.poll();
        assert!(
            app.encrypt.pubkey.loaded(),
            "pem should land in pubkey slot"
        );
        assert!(app.encrypt.files.is_empty(), "file list should be empty");
    }

    #[test]
    fn drop_encrypt_tab_non_pem_goes_to_file_list() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Encrypt;
        app.route_drop("secret.txt".to_owned(), b"hello world".to_vec(), None);
        assert_eq!(app.encrypt.files.len(), 1, "txt should land in file list");
        assert_eq!(app.encrypt.files[0].name, "secret.txt");
        assert!(!app.encrypt.pubkey.loaded(), "pubkey slot should be empty");
    }

    #[test]
    fn drop_encrypt_tab_multiple_files_accumulate() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Encrypt;
        app.route_drop("a.txt".to_owned(), b"aaa".to_vec(), None);
        app.route_drop("b.txt".to_owned(), b"bbb".to_vec(), None);
        assert_eq!(app.encrypt.files.len(), 2);
    }

    #[test]
    fn drop_decrypt_tab_pem_goes_to_privkey_slot() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Decrypt;
        app.route_drop("privkey.pem".to_owned(), b"key-data".to_vec(), None);
        app.decrypt.privkey.poll();
        assert!(
            app.decrypt.privkey.loaded(),
            "pem should land in privkey slot"
        );
        assert!(app.decrypt.files.is_empty(), "file list should be empty");
    }

    #[test]
    fn drop_decrypt_tab_pqf_goes_to_file_list() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Decrypt;
        app.route_drop("secret.txt.pqf".to_owned(), b"ciphertext".to_vec(), None);
        assert_eq!(app.decrypt.files.len(), 1, "pqf should land in file list");
        assert_eq!(app.decrypt.files[0].name, "secret.txt.pqf");
        assert!(
            !app.decrypt.privkey.loaded(),
            "privkey slot should be empty"
        );
    }

    #[test]
    fn drop_inspect_tab_any_file_goes_to_doctor_slot() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Inspect;
        app.route_drop("anything.pqf".to_owned(), b"data".to_vec(), None);
        app.doctor.file.poll();
        assert!(app.doctor.file.loaded());
    }

    #[test]
    fn drop_keygen_tab_ignored() {
        let mut app = PqfileApp::default(); // default tab is Keygen
        app.route_drop("key.pem".to_owned(), b"data".to_vec(), None);
        app.encrypt.pubkey.poll();
        app.decrypt.privkey.poll();
        app.doctor.file.poll();
        assert!(!app.encrypt.pubkey.loaded());
        assert!(
            app.encrypt.files.is_empty(),
            "encrypt file list should be empty"
        );
        assert!(!app.decrypt.privkey.loaded());
        assert!(
            app.decrypt.files.is_empty(),
            "decrypt file list should be empty"
        );
        assert!(!app.doctor.file.loaded());
    }

    #[test]
    fn drop_extension_matching_is_case_insensitive() {
        let mut app = PqfileApp::default();
        app.tab = Tab::Encrypt;
        app.route_drop("PUBKEY.PEM".to_owned(), b"key-data".to_vec(), None);
        app.encrypt.pubkey.poll();
        assert!(
            app.encrypt.pubkey.loaded(),
            "uppercase .PEM should route to pubkey slot"
        );
    }

    // ── Certificates (Keys tab panel + Encrypt tab cert-as-recipient) ───────

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn cert_issue_and_verify_roundtrip_via_gui() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();

        let mut app = PqfileApp::default();
        app.settings.output_dir = tmp.path().to_string_lossy().into_owned();
        app.cert.issue_ca_key = loaded_input("ca_sk.pem", ca.sk_pem.into_bytes(), None);
        app.cert.issue_subject_key =
            loaded_input("pubkey.pem", subject_pub.clone().into_bytes(), None);
        app.cert.issue_label = "alice's laptop".to_owned();
        app.cert.issue_valid_days = 365;
        app.cert.issue_allow_encrypt = true;
        app.do_issue_cert();
        let OpStatus::Ok(_) = &app.cert.issue_status else {
            panic!("issue_cert failed: {:?}", app.cert.issue_status);
        };

        let cert_path = app.cert.issue_output_path.clone().expect("output path set");
        let cert_pem = std::fs::read_to_string(&cert_path).unwrap();

        let cert =
            pqfile::cert::verify_cert(&ca.vk_pem, &cert_pem, crate::types::current_unix_secs())
                .unwrap();
        assert_eq!(cert.label, "alice's laptop");
        assert!(cert.permits(pqfile::cert::cert_use::ENCRYPT));
        assert!(!cert.permits(pqfile::cert::cert_use::SIGN));
        assert_eq!(cert.subject_pem, subject_pub);
    }

    #[test]
    fn cert_verify_via_gui_accepts_valid_certificate() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "alice's laptop",
            pqfile::cert::cert_use::ENCRYPT,
        );

        let mut app = PqfileApp::default();
        app.cert.verify_ca_vk = loaded_input("ca_vk.pem", ca.vk_pem.into_bytes(), None);
        app.cert.verify_cert = loaded_input("subject.cert", cert_pem.into_bytes(), None);
        app.do_verify_cert();

        assert!(matches!(app.cert.verify_status, OpStatus::Ok(_)));
        let result = app.cert.verify_result.expect("verify result populated");
        assert_eq!(result.label, "alice's laptop");
        assert!(result.permits(pqfile::cert::cert_use::ENCRYPT));
    }

    #[test]
    fn cert_verify_via_gui_rejects_wrong_ca_key() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let other_ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "x",
            pqfile::cert::cert_use::ENCRYPT,
        );

        let mut app = PqfileApp::default();
        app.cert.verify_ca_vk = loaded_input("ca_vk.pem", other_ca.vk_pem.into_bytes(), None);
        app.cert.verify_cert = loaded_input("subject.cert", cert_pem.into_bytes(), None);
        app.do_verify_cert();

        assert!(matches!(app.cert.verify_status, OpStatus::Err(_)));
        assert!(app.cert.verify_result.is_none());
    }

    #[test]
    fn encrypt_promotes_certificate_recipient_when_ca_key_loaded() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "test recipient",
            pqfile::cert::cert_use::ENCRYPT,
        );

        let mut app = PqfileApp::default();
        app.encrypt.ca_key = loaded_input("ca_vk.pem", ca.vk_pem.into_bytes(), None);
        app.encrypt.pubkey = loaded_input("recipient.cert", cert_pem.into_bytes(), None);
        app.poll_files();

        assert!(matches!(app.encrypt.recipient_error, OpStatus::None));
        assert_eq!(app.encrypt.recipients.len(), 1);
        assert_eq!(app.encrypt.recipients[0].pem, subject_pub);
        assert!(app.encrypt.recipients[0].name.contains("test recipient"));
    }

    #[test]
    fn encrypt_certificate_recipient_without_ca_key_sets_error() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "test recipient",
            pqfile::cert::cert_use::ENCRYPT,
        );

        let mut app = PqfileApp::default();
        app.encrypt.pubkey = loaded_input("recipient.cert", cert_pem.into_bytes(), None);
        app.poll_files();

        assert!(matches!(app.encrypt.recipient_error, OpStatus::Err(_)));
        assert!(app.encrypt.recipients.is_empty());
    }

    #[test]
    fn encrypt_certificate_recipient_wrong_use_sets_error() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let subject_signer = pqfile::sign::sign_keygen_bytes(None).unwrap();
        // Certified for SIGN only, then presented as an Encrypt recipient.
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_signer.vk_pem,
            "sign-only cert",
            pqfile::cert::cert_use::SIGN,
        );

        let mut app = PqfileApp::default();
        app.encrypt.ca_key = loaded_input("ca_vk.pem", ca.vk_pem.into_bytes(), None);
        app.encrypt.pubkey = loaded_input("recipient.cert", cert_pem.into_bytes(), None);
        app.poll_files();

        assert!(matches!(app.encrypt.recipient_error, OpStatus::Err(_)));
        assert!(app.encrypt.recipients.is_empty());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn cert_revoke_via_gui_then_verify_reports_revoked() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "x",
            pqfile::cert::cert_use::ENCRYPT,
        );

        let mut app = PqfileApp::default();
        app.settings.output_dir = tmp.path().to_string_lossy().into_owned();
        app.cert.revoke_ca_key = loaded_input("ca_sk.pem", ca.sk_pem.into_bytes(), None);
        app.cert.revoke_cert = loaded_input("subject.cert", cert_pem.clone().into_bytes(), None);
        app.cert.revoke_reason = "compromised".to_owned();
        app.do_revoke_cert();
        let OpStatus::Ok(_) = &app.cert.revoke_status else {
            panic!("revoke_cert failed: {:?}", app.cert.revoke_status);
        };
        let list_path = app
            .cert
            .revoke_output_path
            .clone()
            .expect("output path set");
        let list_pem = std::fs::read_to_string(&list_path).unwrap();

        // Verifying the now-revoked cert with the list loaded reports it as revoked.
        let mut verify_app = PqfileApp::default();
        verify_app.cert.verify_ca_vk = loaded_input("ca_vk.pem", ca.vk_pem.into_bytes(), None);
        verify_app.cert.verify_cert = loaded_input("subject.cert", cert_pem.into_bytes(), None);
        verify_app.cert.verify_revocations =
            loaded_input("revocations.pem", list_pem.into_bytes(), None);
        verify_app.do_verify_cert();

        assert!(matches!(verify_app.cert.verify_status, OpStatus::Err(_)));
        assert!(verify_app.cert.verify_result.is_none());
    }

    #[test]
    fn encrypt_certificate_recipient_revoked_sets_error() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "test recipient",
            pqfile::cert::cert_use::ENCRYPT,
        );
        let now = crate::types::current_unix_secs();
        let list_pem =
            pqfile::cert::revoke_cert(&ca.sk_pem, None, None, &cert_pem, "leaked", now).unwrap();

        let mut app = PqfileApp::default();
        app.encrypt.ca_key = loaded_input("ca_vk.pem", ca.vk_pem.into_bytes(), None);
        app.encrypt.ca_revocations = loaded_input("revocations.pem", list_pem.into_bytes(), None);
        app.encrypt.pubkey = loaded_input("recipient.cert", cert_pem.into_bytes(), None);
        app.poll_files();

        assert!(matches!(app.encrypt.recipient_error, OpStatus::Err(_)));
        assert!(app.encrypt.recipients.is_empty());
    }

    #[test]
    fn encrypt_certificate_recipient_unrevoked_still_accepted_with_revocations_loaded() {
        let ca = pqfile::sign::sign_keygen_bytes(None).unwrap();
        let (revoked_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let (subject_pub, _) = pqfile::keygen::keygen_bytes(768, None).unwrap();
        let revoked_cert_pem = issue_test_cert(
            &ca.sk_pem,
            &revoked_pub,
            "revoked",
            pqfile::cert::cert_use::ENCRYPT,
        );
        let cert_pem = issue_test_cert(
            &ca.sk_pem,
            &subject_pub,
            "untouched",
            pqfile::cert::cert_use::ENCRYPT,
        );
        let now = crate::types::current_unix_secs();
        let list_pem =
            pqfile::cert::revoke_cert(&ca.sk_pem, None, None, &revoked_cert_pem, "leaked", now)
                .unwrap();

        let mut app = PqfileApp::default();
        app.encrypt.ca_key = loaded_input("ca_vk.pem", ca.vk_pem.into_bytes(), None);
        app.encrypt.ca_revocations = loaded_input("revocations.pem", list_pem.into_bytes(), None);
        app.encrypt.pubkey = loaded_input("recipient.cert", cert_pem.into_bytes(), None);
        app.poll_files();

        assert!(matches!(app.encrypt.recipient_error, OpStatus::None));
        assert_eq!(app.encrypt.recipients.len(), 1);
        assert_eq!(app.encrypt.recipients[0].pem, subject_pub);
    }

    #[cfg(all(feature = "stego", not(target_arch = "wasm32")))]
    #[test]
    fn stego_bury_exhume_roundtrip_via_gui() {
        use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};
        use std::io::Cursor;

        let tmp = tempfile::tempdir().unwrap();
        let mut app = PqfileApp::default();
        app.settings.output_dir = tmp.path().to_string_lossy().into_owned();

        let cover_img = ImageBuffer::from_fn(64, 64, |x, y| {
            Rgb([(x % 256) as u8, (y % 256) as u8, ((x + y) % 256) as u8])
        });
        let mut cover_bytes = Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(cover_img)
            .write_to(&mut cover_bytes, ImageFormat::Png)
            .unwrap();
        let payload =
            b"-----BEGIN PRIVATE KEY-----\nfake test key\n-----END PRIVATE KEY-----".to_vec();

        app.stego.bury_cover = loaded_input("cover.png", cover_bytes.into_inner(), None);
        app.stego.bury_payload = loaded_input("privkey.pem", payload.clone(), None);
        *app.stego.bury_passphrase = "gui test passphrase".to_owned();
        *app.stego.bury_passphrase_confirm = "gui test passphrase".to_owned();
        app.do_stego_bury();
        let OpStatus::Ok(_) = &app.stego.bury_status else {
            panic!("bury failed: {:?}", app.stego.bury_status);
        };
        let stego_path = app
            .stego
            .bury_output_path
            .clone()
            .expect("bury output path set");
        let stego_bytes = std::fs::read(&stego_path).unwrap();

        app.stego.exhume_image = loaded_input("stego.png", stego_bytes, None);
        app.stego.exhume_filename = "recovered.pem".to_owned();
        *app.stego.exhume_passphrase = "gui test passphrase".to_owned();
        app.do_stego_exhume();
        let OpStatus::Ok(_) = &app.stego.exhume_status else {
            panic!("exhume failed: {:?}", app.stego.exhume_status);
        };
        let recovered_path = app
            .stego
            .exhume_output_path
            .clone()
            .expect("exhume output path set");
        let recovered = std::fs::read(&recovered_path).unwrap();
        assert_eq!(recovered, payload);
    }
}
