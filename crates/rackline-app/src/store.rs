//! What Rackline keeps on disk: one encrypted vault file.
//!
//! The vault holds the rack (server entries), settings and the agent's rules.
//! Private keys never go in: entries point at key files by path. The file is
//! sealed by `rackline-vault` (Argon2id + XChaCha20-Poly1305) and written with
//! owner-only permissions.

use std::path::{Path, PathBuf};

use rackline_core::Server;
use serde::{Deserialize, Serialize};

/// Everything inside the vault.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultData {
    pub version: u32,
    pub servers: Vec<Server>,
    pub settings: Settings,
    /// Local time of the last unlock, shown on the lock screen.
    pub last_unlock: Option<String>,
    /// Host keys you verified in Rackline, used next to `~/.ssh/known_hosts`.
    pub pins: Vec<PinnedKey>,
    /// One fleet score per day, newest last, for the Security sparkline.
    pub score_log: Vec<(String, u8)>,
    /// The hardening runs Rackline made, newest last, so they can be undone.
    pub changes: Vec<Change>,
    /// Restore checks run from the Backups screen, newest last.
    pub drills: Vec<Drill>,
    /// The AI agent's audit log: prompts, plans, commands and output.
    pub audit: Vec<crate::agentcore::AuditEntry>,
}

/// A restore check: the latest dump of a dataset was read back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Drill {
    pub server: String,
    pub dataset: String,
    /// `YYYY-MM-DD`.
    pub when: String,
    pub ok: bool,
    pub detail: String,
}

/// A host key verified by you and pinned in the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedKey {
    /// `host` for port 22, `[host]:port` otherwise, as in known_hosts.
    pub host: String,
    /// `type base64`.
    pub key: String,
    pub fingerprint: String,
    pub added: String,
}

/// One change Rackline made to a server, with where its backup lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub server: String,
    pub when: String,
    pub what: String,
    /// Remote folder holding the backup and `undo.sh`.
    pub backup: String,
}

impl VaultData {
    /// Record today's fleet score, keeping a month.
    pub fn log_score(&mut self, score: u8) {
        let today = jiff::ZonedDateTime::now().strftime("%Y-%m-%d").to_string();
        match self.score_log.last_mut() {
            Some((d, s)) if *d == today => *s = score,
            _ => self.score_log.push((today, score)),
        }
        let n = self.score_log.len();
        if n > 30 {
            self.score_log.drain(..n - 30);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemePref {
    #[default]
    Dark,
    Light,
    System,
}

/// The overall look, picked under Settings → Personalisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Look {
    /// Flat, neutral, table-first. The default.
    #[default]
    Clean,
    /// The hardware rack: faceplates, LEDs, amber glow.
    Rack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Glow {
    #[default]
    Full,
    Subtle,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub look: Look,
    pub theme: ThemePref,
    /// Index into [`ACCENTS`].
    pub accent: usize,
    pub compact: bool,
    pub glow: Glow,
    pub terminal_follows_theme: bool,
    pub terminal_font_px: u8,
    /// Lock after this many idle minutes.
    pub lock_after_min: u32,
    /// Clear copied secrets from the clipboard after 30 seconds.
    pub clear_clipboard: bool,
    pub schedule_daylight: bool,
    pub agent: AgentSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            look: Look::Clean,
            theme: ThemePref::Dark,
            accent: 0,
            compact: false,
            glow: Glow::Full,
            terminal_follows_theme: true,
            terminal_font_px: 13,
            lock_after_min: 15,
            clear_clipboard: true,
            schedule_daylight: false,
            agent: AgentSettings::default(),
        }
    }
}

/// The AI agent is off until you give it a model and a key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentSettings {
    pub enabled: bool,
    /// An OpenAI-compatible or Anthropic endpoint.
    pub endpoint: String,
    pub model: String,
    /// API key, kept only inside the encrypted vault.
    pub api_key: String,
    /// Rules, in order: read logs, restart, edit files, sudo rm, secrets.
    pub rules: Vec<(String, Rule)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rule {
    Auto,
    Ask,
    Never,
    Masked,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "https://api.anthropic.com/v1/messages".into(),
            model: String::new(),
            api_key: String::new(),
            rules: vec![
                ("read logs".into(), Rule::Auto),
                ("restart".into(), Rule::Ask),
                ("edit files".into(), Rule::Ask),
                ("sudo rm".into(), Rule::Never),
                ("secrets".into(), Rule::Masked),
            ],
        }
    }
}

/// Accent choices from the design: amber, green, blue, violet, rose.
pub const ACCENTS: [u32; 5] = [0xFFB224, 0x3DD68C, 0x6CC4FF, 0xB18CFF, 0xFF6369];

pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Where the vault lives: the platform's per-user app data folder.
pub fn vault_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RACKLINE_VAULT") {
        return Some(PathBuf::from(p));
    }
    let dir = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support/Rackline")
    } else if cfg!(windows) {
        PathBuf::from(std::env::var_os("APPDATA")?).join("Rackline")
    } else if let Some(x) = std::env::var_os("XDG_DATA_HOME").filter(|x| !x.is_empty()) {
        PathBuf::from(x).join("rackline")
    } else {
        home()?.join(".local/share/rackline")
    };
    Some(dir.join("vault.rackline"))
}

/// The vault path shortened for display, e.g. `~/Library/…/Rackline/vault`.
pub fn vault_path_short() -> String {
    let Some(p) = vault_path() else {
        return "app data folder".into();
    };
    let s = p.display().to_string();
    let s = match home() {
        Some(h) => s.replacen(&h.display().to_string(), "~", 1),
        None => s,
    };
    if s.len() > 34 {
        let parts: Vec<&str> = s.split(['/', '\\']).collect();
        if parts.len() > 3 {
            return format!(
                "{}/{}/…/{}",
                parts[0],
                parts[1],
                parts[parts.len() - 2..].join("/")
            );
        }
    }
    s
}

pub fn vault_exists() -> bool {
    vault_path().is_some_and(|p| p.exists())
}

/// "this Mac", "this PC" or "this computer", for copy.
pub fn this_device() -> &'static str {
    if cfg!(target_os = "macos") {
        "this Mac"
    } else if cfg!(windows) {
        "this PC"
    } else {
        "this computer"
    }
}

/// A public key found in `~/.ssh`. Only the `.pub` file is read.
#[derive(Debug, Clone)]
pub struct LocalKey {
    pub file: String,
    /// A FIDO security key (`sk-…`), such as a YubiKey.
    pub hardware: bool,
    /// The public key's base64 blob, which is how it shows up on servers.
    pub blob: String,
    pub comment: String,
}

pub fn local_keys() -> Vec<LocalKey> {
    let Some(dir) = home().map(|h| h.join(".ssh")) else {
        return vec![];
    };
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return vec![];
    };
    let mut out: Vec<LocalKey> = rd
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "pub"))
        .filter_map(|e| {
            let text = std::fs::read_to_string(e.path()).ok()?;
            let mut it = text.split_whitespace();
            let kind = it.next()?.to_string();
            let blob = it.next()?.to_string();
            let comment = it.collect::<Vec<_>>().join(" ");
            Some(LocalKey {
                blob,
                comment,
                file: e
                    .path()
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default(),
                hardware: kind.starts_with("sk-"),
            })
        })
        .collect();
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}

/// Read `~/.ssh/config` as text, if there is one.
pub fn ssh_config_text() -> Option<String> {
    std::fs::read_to_string(home()?.join(".ssh/config")).ok()
}

/// Turn a key path into something short to show: `~/.ssh/id_ed25519` → `id_ed25519`.
pub fn key_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_vaults_fill_in_defaults() {
        let d: VaultData = serde_json::from_str(r#"{"servers":[]}"#).unwrap();
        assert_eq!(d.settings.lock_after_min, 15);
        assert!(!d.settings.agent.enabled);
    }
}
