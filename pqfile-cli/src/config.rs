//! User config file (`~/.config/pqfile/config.toml` / `%APPDATA%\pqfile\config.toml`)
//! supplying default `-r`/`-k` values for `encrypt`/`decrypt`/`check`.

use std::collections::HashMap;
use std::path::PathBuf;

use pqfile::error::PqfileError;

/// Optional user defaults loaded from the config file. Explicit flags always win;
/// the config is only consulted when the corresponding flag is absent, and never
/// when `--no-config` is passed.
#[derive(Default)]
pub(crate) struct CliConfig {
    /// Default recipient for `encrypt`: a `pqf1…` string or a pubkey.pem path.
    pub(crate) recipient: Option<String>,
    /// Default private key path for `decrypt` / `check`.
    pub(crate) key: Option<PathBuf>,
    /// Named recipient sets from the `[groups]` table, e.g. `team-security = [...]`.
    /// Each value is a list of `pqf1…` strings and/or pubkey.pem paths, expanded
    /// in place of a `-r` argument that names a group.
    pub(crate) groups: HashMap<String, Vec<String>>,
    /// `pq_only = true`: refuse classical-only operations (see `--pq-only`).
    pub(crate) pq_only: bool,
    /// Default audit log path for `encrypt`/`decrypt --audit-log`.
    #[cfg(feature = "audit")]
    pub(crate) audit_log: Option<PathBuf>,
    /// Default operator signing key for `--audit-log`.
    #[cfg(feature = "audit")]
    pub(crate) audit_key: Option<PathBuf>,
    /// Default auditor public key for `--audit-log`.
    #[cfg(feature = "audit")]
    pub(crate) audit_recipient: Option<String>,
}

/// Platform config file location: `%APPDATA%\pqfile\config.toml` on Windows,
/// `$XDG_CONFIG_HOME/pqfile/config.toml` (falling back to `~/.config/...`) elsewhere.
fn config_path() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("pqfile").join("config.toml"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|base| base.join("pqfile").join("config.toml"))
    }
}

/// Loads the config file, treating a missing file as empty defaults but a
/// malformed file as a hard error — silently ignoring a typo would make the
/// command behave differently than the user configured.
pub(crate) fn load_config(no_config: bool) -> Result<CliConfig, PqfileError> {
    if no_config {
        return Ok(CliConfig::default());
    }
    let Some(path) = config_path() else {
        return Ok(CliConfig::default());
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CliConfig::default()),
        Err(e) => return Err(PqfileError::Io(e)),
    };
    parse_config_toml(&text).map_err(|msg| {
        PqfileError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: {msg}", path.display()),
        ))
    })
}

/// Parses the strict TOML subset the config file uses: `key = "value"` pairs,
/// blank lines, `#` comments, and one recognized table header (`[groups]`)
/// whose entries are `name = ["value", ...]` string arrays. Only basic
/// strings with `\\` and `\"` escapes are accepted; unknown keys and unknown
/// table headers are ignored for forward compatibility.
fn parse_config_toml(text: &str) -> Result<CliConfig, String> {
    let mut cfg = CliConfig::default();
    let mut in_groups = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_groups = header.trim() == "groups";
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {}: expected `key = \"value\"`", idx + 1));
        };
        let key = k.trim();
        if in_groups {
            let members =
                parse_toml_string_array(v.trim()).map_err(|e| format!("line {}: {e}", idx + 1))?;
            cfg.groups.insert(key.to_owned(), members);
            continue;
        }
        if key == "pq_only" {
            cfg.pq_only =
                parse_toml_bool(v.trim()).map_err(|e| format!("line {}: {e}", idx + 1))?;
            continue;
        }
        let val =
            parse_toml_basic_string(v.trim()).map_err(|e| format!("line {}: {e}", idx + 1))?;
        match key {
            "recipient" => cfg.recipient = Some(val),
            "key" => cfg.key = Some(PathBuf::from(val)),
            #[cfg(feature = "audit")]
            "audit_log" => cfg.audit_log = Some(PathBuf::from(val)),
            #[cfg(feature = "audit")]
            "audit_key" => cfg.audit_key = Some(PathBuf::from(val)),
            #[cfg(feature = "audit")]
            "audit_recipient" => cfg.audit_recipient = Some(val),
            _ => {}
        }
    }
    Ok(cfg)
}

/// Parses a TOML array of basic strings, e.g. `["a", "b"]` or `[]`, with
/// optional whitespace and a trailing comma before the closing bracket.
/// A trailing `#` comment after the closing bracket is allowed, matching
/// `parse_toml_basic_string`.
fn parse_toml_string_array(v: &str) -> Result<Vec<String>, String> {
    let inner = v
        .strip_prefix('[')
        .ok_or("value must be an array, e.g. [\"a\", \"b\"]")?;
    let Some(close) = inner.find(']') else {
        return Err("unterminated array (missing `]`)".to_owned());
    };
    let tail = inner[close + 1..].trim_start();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err("unexpected content after closing `]`".to_owned());
    }
    let body = inner[..close].trim();
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = body.split(',').collect();
    let mut out = Vec::with_capacity(parts.len());
    for (i, item) in parts.iter().enumerate() {
        let item = item.trim();
        if item.is_empty() {
            // Allow only a single trailing comma, e.g. `["a", "b",]`; an
            // empty element anywhere else, e.g. `["a", , "b"]`, is an error.
            if i == parts.len() - 1 {
                continue;
            }
            return Err("empty array element".to_owned());
        }
        out.push(parse_toml_basic_string(item)?);
    }
    Ok(out)
}

/// Parses a bare TOML boolean (`true` / `false`), allowing a trailing `#` comment.
fn parse_toml_bool(v: &str) -> Result<bool, String> {
    let v = v.split_once('#').map_or(v, |(before, _)| before).trim();
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("expected `true` or `false`, got `{v}`")),
    }
}

fn parse_toml_basic_string(v: &str) -> Result<String, String> {
    let rest = v
        .strip_prefix('"')
        .ok_or("value must be a double-quoted string")?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                let tail = chars.as_str().trim_start();
                if tail.is_empty() || tail.starts_with('#') {
                    return Ok(out);
                }
                return Err("unexpected content after closing quote".to_owned());
            }
            '\\' => match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => return Err(format!("unsupported escape `\\{other}`")),
                None => return Err("dangling escape at end of string".to_owned()),
            },
            other => out.push(other),
        }
    }
    Err("unterminated string".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn config_toml_parses_pq_only() {
        assert!(!parse_config_toml("").unwrap().pq_only);
        assert!(
            parse_config_toml(
                "pq_only = true  # strict
"
            )
            .unwrap()
            .pq_only
        );
        assert!(
            !parse_config_toml(
                "pq_only = false
"
            )
            .unwrap()
            .pq_only
        );
        // A quoted or misspelled value is an error, not a silent "off".
        assert!(parse_config_toml(
            "pq_only = \"true\"
"
        )
        .is_err());
        assert!(parse_config_toml(
            "pq_only = yes
"
        )
        .is_err());
    }

    #[test]
    fn config_toml_parses_recipient_and_key() {
        let cfg = parse_config_toml(
            "# defaults\n\
             recipient = \"pqf1abcdef\"  # trailing comment\n\
             \n\
             key = \"C:\\\\keys\\\\privkey.pem\"\n\
             future_knob = \"ignored\"\n",
        )
        .unwrap();
        assert_eq!(cfg.recipient.as_deref(), Some("pqf1abcdef"));
        assert_eq!(cfg.key.as_deref(), Some(Path::new("C:\\keys\\privkey.pem")));
    }

    #[cfg(feature = "audit")]
    #[test]
    fn config_toml_parses_audit_settings() {
        let cfg = parse_config_toml(
            "audit_log = \"C:\\\\logs\\\\audit.log\"\n\
             audit_key = \"C:\\\\keys\\\\sign_privkey.pem\"\n\
             audit_recipient = \"pqf1auditor\"\n",
        )
        .unwrap();
        assert_eq!(
            cfg.audit_log.as_deref(),
            Some(Path::new("C:\\logs\\audit.log"))
        );
        assert_eq!(
            cfg.audit_key.as_deref(),
            Some(Path::new("C:\\keys\\sign_privkey.pem"))
        );
        assert_eq!(cfg.audit_recipient.as_deref(), Some("pqf1auditor"));
    }

    #[test]
    fn config_toml_rejects_malformed_lines() {
        assert!(parse_config_toml("recipient = unquoted").is_err());
        assert!(parse_config_toml("just some words").is_err());
        assert!(parse_config_toml("key = \"unterminated").is_err());
        assert!(parse_config_toml("key = \"bad escape \\n\"").is_err());
        assert!(parse_config_toml("key = \"trailing\" junk").is_err());
    }

    #[test]
    fn config_toml_parses_groups_table() {
        let cfg = parse_config_toml(
            "recipient = \"pqf1default\"\n\
             \n\
             [groups]\n\
             team-security = [\"pqf1aaa\", \"pqf1bbb\", \"path/to/pubkey.pem\"]  # comment\n\
             empty-group = []\n\
             trailing-comma = [\"pqf1ccc\",]\n",
        )
        .unwrap();
        assert_eq!(cfg.recipient.as_deref(), Some("pqf1default"));
        assert_eq!(
            cfg.groups.get("team-security").cloned(),
            Some(vec![
                "pqf1aaa".to_owned(),
                "pqf1bbb".to_owned(),
                "path/to/pubkey.pem".to_owned()
            ])
        );
        assert_eq!(cfg.groups.get("empty-group").cloned(), Some(Vec::new()));
        assert_eq!(
            cfg.groups.get("trailing-comma").cloned(),
            Some(vec!["pqf1ccc".to_owned()])
        );
    }

    #[test]
    fn config_toml_ignores_unknown_table_headers() {
        let cfg = parse_config_toml(
            "[future_table]\n\
             some_key = \"ignored\"\n\
             \n\
             recipient = \"pqf1default\"\n",
        )
        .unwrap();
        assert_eq!(cfg.recipient.as_deref(), Some("pqf1default"));
        assert!(cfg.groups.is_empty());
    }

    #[test]
    fn config_toml_rejects_malformed_group_arrays() {
        assert!(parse_config_toml("[groups]\nteam = \"not-an-array\"\n").is_err());
        assert!(parse_config_toml("[groups]\nteam = [\"unterminated\n").is_err());
        assert!(parse_config_toml("[groups]\nteam = [\"a\", , \"b\"]\n").is_err());
        assert!(parse_config_toml("[groups]\nteam = [\"a\"] junk\n").is_err());
    }
}
