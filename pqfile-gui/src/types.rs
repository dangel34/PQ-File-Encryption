use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum Tab {
    Keys,
    #[default]
    Keygen,
    Encrypt,
    Decrypt,
    Sign,
    Signcrypt,
    SealedSender,
    Archive,
    Shamir,
    Inspect,
    Clipboard,
    Settings,
}

/// The tabs shown in the primary nav row (the everyday encrypt/decrypt/key-management
/// path). Settings is rendered separately, pinned at the end of the row.
pub(crate) const PRIMARY_TABS: [Tab; 4] = [Tab::Keys, Tab::Keygen, Tab::Encrypt, Tab::Decrypt];

/// The specialized/PKI/multi-party tools tucked under the "More Tools" overflow menu.
pub(crate) const ADVANCED_TABS: [Tab; 7] = [
    Tab::Sign,
    Tab::Signcrypt,
    Tab::SealedSender,
    Tab::Archive,
    Tab::Shamir,
    Tab::Inspect,
    Tab::Clipboard,
];

/// Every tab, in nav-row order followed by the "More Tools" order, with
/// Settings last - the full set the command palette searches over.
pub(crate) const ALL_TABS: [Tab; 12] = [
    Tab::Keys,
    Tab::Keygen,
    Tab::Encrypt,
    Tab::Decrypt,
    Tab::Sign,
    Tab::Signcrypt,
    Tab::SealedSender,
    Tab::Archive,
    Tab::Shamir,
    Tab::Inspect,
    Tab::Clipboard,
    Tab::Settings,
];

/// Stable string key (for URL-hash deep-linking and persisted last-tab) and
/// display label (icon + text, for the nav row and "More Tools" menu) for a
/// tab. [`tab_key`]/[`tab_label`] are thin accessors over this single match
/// so the two never drift out of sync with each other.
fn tab_key_and_label(tab: Tab) -> (&'static str, &'static str) {
    match tab {
        Tab::Keys => ("keys", "🗝 Keys"),
        Tab::Keygen => ("keygen", "🔑 Keygen"),
        Tab::Encrypt => ("encrypt", "🔒 Encrypt"),
        Tab::Decrypt => ("decrypt", "🔓 Decrypt"),
        Tab::Sign => ("sign", "✏ Sign"),
        Tab::Signcrypt => ("signcrypt", "🔏 Sign & Encrypt"),
        Tab::SealedSender => ("sealed-sender", "🕶 Sealed Sender"),
        Tab::Archive => ("archive", "📦 Archive"),
        Tab::Shamir => ("shamir", "🔀 Split Key (Shamir)"),
        Tab::Inspect => ("inspect", "🔍 Health Check"),
        Tab::Clipboard => ("clipboard", "📋 Clipboard"),
        Tab::Settings => ("settings", "⚙ Settings"),
    }
}

/// Stable string key for a tab, used for both URL-hash deep-linking (WASM) and
/// persisting the last-visited tab across sessions (native).
pub(crate) fn tab_key(tab: Tab) -> &'static str {
    tab_key_and_label(tab).0
}

/// Display label (icon + text) for a tab, shared by the primary nav row and
/// the "More Tools" overflow menu.
pub(crate) fn tab_label(tab: Tab) -> &'static str {
    tab_key_and_label(tab).1
}

/// Inverse of [`tab_key`], plus a couple of legacy/alias spellings.
pub(crate) fn tab_from_key(key: &str) -> Option<Tab> {
    match key {
        "keys" => Some(Tab::Keys),
        "keygen" | "generate" => Some(Tab::Keygen),
        "encrypt" => Some(Tab::Encrypt),
        "decrypt" => Some(Tab::Decrypt),
        "sign" => Some(Tab::Sign),
        "signcrypt" => Some(Tab::Signcrypt),
        "sealed-sender" | "sealed_sender" => Some(Tab::SealedSender),
        "archive" => Some(Tab::Archive),
        "shamir" => Some(Tab::Shamir),
        "inspect" | "doctor" => Some(Tab::Inspect),
        "clipboard" | "tools" => Some(Tab::Clipboard),
        "settings" => Some(Tab::Settings),
        _ => None,
    }
}

#[derive(Clone, Default, Debug)]
pub(crate) enum OpStatus {
    #[default]
    None,
    Ok(String),
    Err(String),
}

/// One line in the watchfolder's rolling log. A typed level rather than a
/// leading-character convention (e.g. reusing the same ✔/⚠/✖ glyphs as
/// `Inspect`'s `CheckKind`), so the color the UI renders it in isn't derived
/// by re-parsing the message text. Native-only, like the watchfolder itself.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub(crate) enum WatchLogLevel {
    Ok,
    Warn,
    Err,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub(crate) struct WatchLogEntry {
    pub(crate) level: WatchLogLevel,
    pub(crate) text: String,
}

pub(crate) struct PickedFile {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
    pub(crate) path: Option<PathBuf>,
    pub(crate) error: Option<String>,
}

pub(crate) type Pending = Arc<Mutex<Option<PickedFile>>>;
pub(crate) type BatchPending = Arc<Mutex<Option<Vec<PickedFile>>>>;

/// A remembered key pair in the key management panel (native-only).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct KeyEntry {
    pub(crate) label: String,
    pub(crate) pubkey_path: PathBuf,
    pub(crate) privkey_path: Option<PathBuf>,
    pub(crate) fingerprint: String,
}

/// Shared state for a running batch encrypt or decrypt job. Polled from the
/// UI thread each frame.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct BatchJob {
    pub(crate) done: usize,
    pub(crate) total: usize,
    /// Completed file results: (original index in the tab's file list, status).
    pub(crate) results: Vec<(usize, OpStatus)>,
    pub(crate) finished: bool,
    /// Bytes processed in the current file (0 when idle).
    pub(crate) current_file_bytes_done: u64,
    /// Total bytes of the current file (0 when idle or unknown).
    pub(crate) current_file_bytes_total: u64,
}

#[cfg(not(target_arch = "wasm32"))]
impl BatchJob {
    pub(crate) fn new(total: usize) -> Self {
        Self {
            done: 0,
            total,
            results: Vec::new(),
            finished: false,
            current_file_bytes_done: 0,
            current_file_bytes_total: 0,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) type BatchJobHandle = Arc<Mutex<BatchJob>>;

pub(crate) struct MultiFileEntry {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) path: Option<PathBuf>,
    pub(crate) status: OpStatus,
}

impl Drop for MultiFileEntry {
    /// Entries hold Shamir shares and private keys as well as ordinary files.
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.data);
    }
}

/// Which algorithm to use when generating a key pair.
#[derive(Clone, Copy, PartialEq, Default)]
pub(crate) enum KeygenAlgorithm {
    MlKem512,
    #[default]
    MlKem768,
    MlKem1024,
    XWing,
    HybridX25519MlKem768,
    MlDsa65,
    SlhDsa192f,
}

impl KeygenAlgorithm {
    pub(crate) fn level(self) -> u16 {
        match self {
            Self::MlKem512 => 512,
            Self::MlKem768 | Self::HybridX25519MlKem768 => 768,
            Self::MlKem1024 => 1024,
            // keygen() dispatches on the KEM variant id, and X-Wing's is 0x0302.
            Self::XWing => pqfile::format::KEM_VARIANT_XWING,
            Self::MlDsa65 | Self::SlhDsa192f => 0,
        }
    }
    pub(crate) fn hybrid(self) -> bool {
        self == Self::HybridX25519MlKem768
    }
    pub(crate) fn is_signing(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::SlhDsa192f)
    }
    /// Signature algorithm for the signing variants; `None` for KEM variants.
    pub(crate) fn sig_algorithm(self) -> Option<pqfile::sign::SigAlgorithm> {
        match self {
            Self::MlDsa65 => Some(pqfile::sign::SigAlgorithm::MlDsa65),
            Self::SlhDsa192f => Some(pqfile::sign::SigAlgorithm::SlhDsaShake192f),
            _ => None,
        }
    }
}

/// A single encryption recipient (holds the loaded public key PEM).
pub(crate) struct RecipientEntry {
    pub(crate) name: String,
    pub(crate) pem: String,
    pub(crate) variant_name: String,
}

/// Extracts the `# Expires: YYYY-MM-DD` comment from a PEM string, if present.
/// Lines before the first `-----BEGIN` line are searched.
pub(crate) fn read_pem_expiry(pem_str: &str) -> Option<String> {
    for line in pem_str.lines() {
        if let Some(date) = line.strip_prefix("# Expires: ") {
            return Some(date.trim().to_owned());
        }
        if line.starts_with("-----BEGIN") {
            break;
        }
    }
    None
}

/// Returns days until expiry for a "YYYY-MM-DD" date string.
/// Positive = days remaining; 0 = expires today; negative = expired N days ago.
/// Returns `None` if `date_str` is empty, malformed, or system time is unavailable.
pub(crate) fn expiry_days_remaining(date_str: &str) -> Option<i64> {
    let now_days = (current_unix_secs() / 86400) as i64;
    let parts: Vec<i64> = date_str.split('-').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 3 {
        return None;
    }
    let (year, month, day) = (parts[0], parts[1], parts[2]);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let target_days = gregorian_days_since_epoch(year, month, day)?;
    Some(target_days - now_days)
}

/// Gregorian calendar date → days since Unix epoch (1970-01-01), using JDN arithmetic.
fn gregorian_days_since_epoch(year: i64, month: i64, day: i64) -> Option<i64> {
    let (y, m) = if month <= 2 {
        (year - 1, month + 12)
    } else {
        (year, month)
    };
    if y < -4716 {
        return None;
    }
    let a = y / 100;
    let b = 2 - a + a / 4;
    let jdn = ((365.25_f64 * (y + 4716) as f64) as i64)
        + ((30.6001_f64 * (m + 1) as f64) as i64)
        + day
        + b
        - 1524;
    Some(jdn - 2_440_588)
}

/// Days since Unix epoch (1970-01-01) → "YYYY-MM-DD" (reverse JDN), the
/// inverse of [`gregorian_days_since_epoch`].
pub(crate) fn days_since_epoch_to_ymd(days: i64) -> String {
    let jdn = days + 2_440_588;
    let a = jdn + 32044;
    let b = (4 * a + 3) / 146097;
    let c = a - (146097 * b) / 4;
    let d = (4 * c + 3) / 1461;
    let e = c - (1461 * d) / 4;
    let m = (5 * e + 2) / 153;
    let day = e - (153 * m + 2) / 5 + 1;
    let month = m + 3 - 12 * (m / 10);
    let year = 100 * b + d - 4800 + m / 10;
    format!("{year:04}-{month:02}-{day:02}")
}

/// Unix seconds → "YYYY-MM-DD" (UTC, truncated to the day).
pub(crate) fn unix_secs_to_ymd(secs: u64) -> String {
    days_since_epoch_to_ymd((secs / 86_400) as i64)
}

/// Current time as Unix seconds. Returns 0 if system time is unavailable
/// (e.g. before the epoch), which is not a realistic case in practice.
///
/// `std::time::SystemTime::now()` unconditionally panics on `wasm32-unknown-unknown`
/// ("time not implemented on this platform" - there is no OS clock without a
/// JS shim), so wasm uses `js_sys::Date::now()` (milliseconds since the Unix
/// epoch as an `f64`) instead. This is called from `PqfileApp::default()` to
/// seed the keygen expiry date picker, i.e. before the first frame renders,
/// so getting this wrong doesn't just misbehave - it panics during app
/// startup and the loading screen never clears.
pub(crate) fn current_unix_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Returns today's date for the expiry date picker widget.
pub(crate) fn today_date() -> jiff::civil::Date {
    let now_days = (current_unix_secs() / 86400) as i64;
    days_since_epoch_to_ymd(now_days)
        .parse()
        .expect("days_since_epoch_to_ymd always produces a valid YYYY-MM-DD string")
}

/// Parses a "YYYY-MM-DD" string for the expiry date picker widget, falling back to
/// today's date if the string is empty or malformed.
pub(crate) fn parse_expiry_date(date_str: &str) -> jiff::civil::Date {
    date_str.parse().unwrap_or_else(|_| today_date())
}

/// Display name for the key in a public key PEM string, from the library's
/// own parser rather than substring matching (which used to report ML-KEM-512
/// keys as "Unknown").
pub(crate) fn pem_variant_name(pem_str: &str) -> String {
    if let Ok(k) = pqfile::keys::PqfPublicKey::from_pem(pem_str) {
        return pqfile::inspect::kem_variant_name(k.kem_variant()).to_owned();
    }
    if let Ok(k) = pqfile::keys::PqfVerifyingKey::from_pem(pem_str) {
        return k.algorithm().to_owned();
    }
    "Unknown".to_owned()
}

pub(crate) struct FileInput {
    pub(crate) name: String,
    pub(crate) data: Option<Vec<u8>>,
    pub(crate) path: Option<PathBuf>,
    pub(crate) pending: Pending,
}

impl Default for FileInput {
    fn default() -> Self {
        Self {
            name: String::new(),
            data: None,
            path: None,
            pending: Arc::new(Mutex::new(None)),
        }
    }
}

impl FileInput {
    pub(crate) fn poll(&mut self) {
        let loaded = self.pending.try_lock().ok().and_then(|mut g| g.take());
        if let Some(f) = loaded {
            // The previous contents may be a private key or keyfile.
            self.wipe_data();
            self.name = f.name;
            self.data = Some(f.data);
            self.path = f.path;
        }
    }
    pub(crate) fn loaded(&self) -> bool {
        self.data.is_some()
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        self.data
            .as_deref()
            .and_then(|d| std::str::from_utf8(d).ok())
    }

    /// The loaded recipient public key, ready to encrypt to. `Err(missing)`
    /// when nothing is loaded, and an error when the key was loaded from disk
    /// and a `.revoked` sidecar beside it revokes it, the same check the CLI
    /// makes on every `-r <file>` (`pqfile::revoke::check_not_revoked`).
    /// Keys picked in the browser have no path, so no sidecar to check.
    pub(crate) fn recipient_pem(&self, missing: &str) -> Result<String, String> {
        let pem = self.as_str().ok_or_else(|| missing.to_owned())?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(path) = &self.path {
            pqfile::revoke::check_not_revoked(path, pem).map_err(|e| e.to_string())?;
        }
        Ok(pem.to_owned())
    }
    pub(crate) fn clear(&mut self) {
        self.name.clear();
        self.wipe_data();
        self.path = None;
    }
    /// Zeroizes and drops the loaded bytes. A `FileInput` frequently holds a
    /// private key PEM or a keyfile, so it is never just dropped.
    fn wipe_data(&mut self) {
        if let Some(mut d) = self.data.take() {
            zeroize::Zeroize::zeroize(&mut d);
        }
    }
}

impl Drop for FileInput {
    fn drop(&mut self) {
        self.wipe_data();
    }
}

/// Which sub-section is active in the Decrypt tab.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum DecryptSubTab {
    #[default]
    Decrypt,
    Rekey,
    AddRecipient,
}

/// Which mode is active in the Encrypt tab: public-key recipients (v2/v3/v4/v8/v9),
/// or a v10 passphrase-only file with no key pair.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum EncryptMode {
    #[default]
    PublicKey,
    Passphrase,
}

/// Which mode is active in the Decrypt tab: a private key, or a v10
/// passphrase-only file.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum DecryptMode {
    #[default]
    PrivateKey,
    Passphrase,
}

/// Which second factor (if any) accompanies v10 passphrase mode, mirroring the
/// CLI's `--keyfile` / `--fido2` mutual exclusivity. `Fido2` only exists in
/// native builds with the `fido2` feature, and `WebAuthnPrf` only in wasm32
/// builds with the off-by-default `webauthn-prf` feature.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum SecondFactorMode {
    #[default]
    None,
    Keyfile,
    #[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
    Fido2,
    /// Browser-native equivalent of `Fido2` (WebAuthn `prf` extension).
    #[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
    WebAuthnPrf,
}

/// Shared state for a background FIDO2 enrollment or secret-derivation
/// operation (native, `fido2` feature only). Both are single blocking CTAP2
/// round trips run on a spawned thread and polled from the UI thread, unlike
/// the multi-file `EncryptJob`/`DecryptBatchJob` above.
#[cfg(all(not(target_arch = "wasm32"), feature = "fido2"))]
pub(crate) type Fido2Pending<T> = Arc<Mutex<Option<Result<T, String>>>>;

/// Shared state for a background WebAuthn registration or PRF-derivation call
/// (wasm32, `webauthn-prf` feature only). Both are async browser prompts driven via
/// `wasm_bindgen_futures::spawn_local`, polled from the UI thread once per
/// frame - the wasm32 analogue of `Fido2Pending`, which instead blocks a
/// native background thread.
#[cfg(all(target_arch = "wasm32", feature = "webauthn-prf"))]
pub(crate) type WebAuthnPending<T> = Arc<Mutex<Option<Result<T, String>>>>;

/// Which sub-section is active in the Sign tab.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum SignSubTab {
    #[default]
    Sign,
    Verify,
}

/// Which sub-section is active in the Keys tab's certificate panel.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum CertSubTab {
    #[default]
    Issue,
    Verify,
    Revoke,
}

/// Which mode is active in the Signcrypt tab.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum SigncryptSubTab {
    #[default]
    Encrypt,
    Decrypt,
}

/// Which mode is active in the Sealed Sender tab.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum SealedSenderSubTab {
    #[default]
    Identity,
    Seal,
    Unseal,
}

/// Which mode is active in the Keys tab's steganographic key backup panel.
#[cfg(feature = "stego")]
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum StegoSubTab {
    #[default]
    Bury,
    Exhume,
}

/// Which mode is active in the Archive tab.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum ArchiveSubTab {
    #[default]
    Create,
    Extract,
}

/// Which mode is active in the Shamir tab.
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum ShamirSubTab {
    #[default]
    Split,
    Reconstruct,
}

/// Sort order for the key-pair list in the Keys tab (native only).
#[cfg(not(target_arch = "wasm32"))]
#[derive(PartialEq, Default, Clone, Copy)]
pub(crate) enum KeySortOrder {
    #[default]
    NameAsc,
    NameDesc,
    ExpirySoonest,
}

pub(crate) struct Settings {
    pub(crate) dark_mode: bool,
    /// UI zoom applied via `egui::Context::set_zoom_factor`; 1.0 is egui's default.
    pub(crate) ui_scale: f32,
    /// Custom accent color overriding the theme's built-in accent, or `None`
    /// to use the theme default. Applies to both dark and light mode alike.
    pub(crate) accent_color: Option<(u8, u8, u8)>,
    pub(crate) auto_clear: bool,
    pub(crate) confirm_overwrite: bool,
    /// Default KEM algorithm selected in the Keygen tab on startup.
    pub(crate) default_algorithm: KeygenAlgorithm,
    /// If non-zero, the Keygen tab pre-fills the expiry date this many days from today.
    pub(crate) default_expiry_days: u32,
    /// When true, clipboard plaintext is zeroized after `clipboard_clear_secs` seconds.
    pub(crate) clipboard_auto_clear: bool,
    pub(crate) clipboard_clear_secs: u32,
    /// Default output directory for keygen, encrypt, and decrypt (native only).
    /// Empty string means "same folder as the source file / chosen at keygen time".
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) output_dir: String,
    /// The tab the user was on when the app last closed, restored on the next
    /// launch so frequent users don't re-land on Keygen every time.
    pub(crate) last_tab: Tab,
    /// Refuse classical-only operations (sealed sender, SSH key import), like
    /// the CLI's `--pq-only`. `PQFILE_PQC_REQUIRED` overrides it on desktop;
    /// see `pq_policy.rs`.
    pub(crate) pq_only: bool,
    /// When true, checks GitHub for a newer release once per launch. Off by
    /// default: this is the only setting that makes an outbound network
    /// request without the user clicking something first. The "Check for
    /// Updates now" button in this same Settings section always works
    /// regardless of this toggle.
    #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
    pub(crate) auto_check_updates: bool,
    /// Path to the encrypted, signed, hash-chained audit log. Native only -
    /// an append-only log needs true persistent storage, not a fit for the
    /// web build's download-only file model (unlike the FEC sidecar, a
    /// one-time artifact). Empty means audit logging is off; all three of
    /// this, `audit_key_path`, and `audit_recipient_path` must be set
    /// together for it to actually engage.
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    pub(crate) audit_log_path: String,
    /// Operator signing key (ML-DSA/SLH-DSA) used to sign each audit record.
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    pub(crate) audit_key_path: String,
    /// Auditor's ML-KEM public key (or `pqf1…` string); each record is
    /// encrypted to this key.
    #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
    pub(crate) audit_recipient_path: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark_mode: true,
            ui_scale: 1.0,
            accent_color: None,
            auto_clear: false,
            confirm_overwrite: false,
            default_algorithm: KeygenAlgorithm::default(),
            default_expiry_days: 0,
            clipboard_auto_clear: false,
            clipboard_clear_secs: 60,
            #[cfg(not(target_arch = "wasm32"))]
            output_dir: String::new(),
            last_tab: Tab::Keygen,
            pq_only: false,
            #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
            auto_check_updates: false,
            #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
            audit_log_path: String::new(),
            #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
            audit_key_path: String::new(),
            #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
            audit_recipient_path: String::new(),
        }
    }
}

/// Parses a 6-digit hex color string ("RRGGBB") into RGB bytes; returns
/// `None` for an empty or malformed string (an unset custom accent).
fn parse_accent_hex(s: &str) -> Option<(u8, u8, u8)> {
    if s.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(s.get(0..2)?, 16).ok()?;
    let g = u8::from_str_radix(s.get(2..4)?, 16).ok()?;
    let b = u8::from_str_radix(s.get(4..6)?, 16).ok()?;
    Some((r, g, b))
}

/// Reads `key` from storage and parses it, falling back to `default` if the
/// key is absent or fails to parse.
fn get_or<T: std::str::FromStr>(storage: &dyn eframe::Storage, key: &str, default: T) -> T {
    storage
        .get_string(key)
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

impl Settings {
    pub(crate) fn load(storage: &dyn eframe::Storage) -> Self {
        let dark_mode = get_or(storage, "dark_mode", true);
        let ui_scale = get_or(storage, "ui_scale", 1.0f32).clamp(0.7, 1.6);
        let accent_color = storage
            .get_string("accent_color")
            .and_then(|s| parse_accent_hex(&s));
        let auto_clear = get_or(storage, "auto_clear", false);
        let confirm_overwrite = get_or(storage, "confirm_overwrite", false);
        let default_algorithm = match storage
            .get_string("default_algorithm")
            .as_deref()
            .unwrap_or("")
        {
            "512" => KeygenAlgorithm::MlKem512,
            "1024" => KeygenAlgorithm::MlKem1024,
            "xwing" => KeygenAlgorithm::XWing,
            "hybrid768" => KeygenAlgorithm::HybridX25519MlKem768,
            "dsa65" => KeygenAlgorithm::MlDsa65,
            "slh192f" => KeygenAlgorithm::SlhDsa192f,
            _ => KeygenAlgorithm::MlKem768,
        };
        let default_expiry_days = get_or(storage, "default_expiry_days", 0u32);
        let clipboard_auto_clear = get_or(storage, "clipboard_auto_clear", false);
        let clipboard_clear_secs = get_or(storage, "clipboard_clear_secs", 60u32);
        #[cfg(not(target_arch = "wasm32"))]
        let output_dir = storage.get_string("output_dir").unwrap_or_default();
        let last_tab = storage
            .get_string("last_tab")
            .and_then(|s| tab_from_key(&s))
            .unwrap_or(Tab::Keygen);
        let pq_only = get_or(storage, "pq_only", false);
        #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
        let auto_check_updates = get_or(storage, "auto_check_updates", false);
        #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
        let audit_log_path = storage.get_string("audit_log_path").unwrap_or_default();
        #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
        let audit_key_path = storage.get_string("audit_key_path").unwrap_or_default();
        #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
        let audit_recipient_path = storage
            .get_string("audit_recipient_path")
            .unwrap_or_default();
        Self {
            dark_mode,
            ui_scale,
            accent_color,
            auto_clear,
            confirm_overwrite,
            default_algorithm,
            default_expiry_days,
            clipboard_auto_clear,
            clipboard_clear_secs,
            #[cfg(not(target_arch = "wasm32"))]
            output_dir,
            last_tab,
            pq_only,
            #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
            auto_check_updates,
            #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
            audit_log_path,
            #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
            audit_key_path,
            #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
            audit_recipient_path,
        }
    }

    pub(crate) fn save(&self, storage: &mut dyn eframe::Storage) {
        storage.set_string("dark_mode", self.dark_mode.to_string());
        storage.set_string("ui_scale", self.ui_scale.to_string());
        storage.set_string(
            "accent_color",
            self.accent_color
                .map(|(r, g, b)| format!("{r:02x}{g:02x}{b:02x}"))
                .unwrap_or_default(),
        );
        storage.set_string("auto_clear", self.auto_clear.to_string());
        storage.set_string("confirm_overwrite", self.confirm_overwrite.to_string());
        let alg_str = match self.default_algorithm {
            KeygenAlgorithm::MlKem512 => "512",
            KeygenAlgorithm::MlKem768 => "768",
            KeygenAlgorithm::MlKem1024 => "1024",
            KeygenAlgorithm::XWing => "xwing",
            KeygenAlgorithm::HybridX25519MlKem768 => "hybrid768",
            KeygenAlgorithm::MlDsa65 => "dsa65",
            KeygenAlgorithm::SlhDsa192f => "slh192f",
        };
        storage.set_string("default_algorithm", alg_str.to_owned());
        storage.set_string("default_expiry_days", self.default_expiry_days.to_string());
        storage.set_string(
            "clipboard_auto_clear",
            self.clipboard_auto_clear.to_string(),
        );
        storage.set_string(
            "clipboard_clear_secs",
            self.clipboard_clear_secs.to_string(),
        );
        #[cfg(not(target_arch = "wasm32"))]
        storage.set_string("output_dir", self.output_dir.clone());
        storage.set_string("last_tab", tab_key(self.last_tab).to_owned());
        storage.set_string("pq_only", self.pq_only.to_string());
        #[cfg(all(not(target_arch = "wasm32"), feature = "update-check"))]
        storage.set_string("auto_check_updates", self.auto_check_updates.to_string());
        #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
        storage.set_string("audit_log_path", self.audit_log_path.clone());
        #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
        storage.set_string("audit_key_path", self.audit_key_path.clone());
        #[cfg(all(not(target_arch = "wasm32"), feature = "audit"))]
        storage.set_string("audit_recipient_path", self.audit_recipient_path.clone());
    }
}
