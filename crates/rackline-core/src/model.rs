use serde::{Deserialize, Serialize};

/// A server in the rack. This is what is stored in the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// Short name shown on the faceplate, e.g. `prod-api-01`.
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Path to a private key on disk, if any. Keys never enter the vault.
    pub identity_file: Option<String>,
    /// Jump host alias, from `ProxyJump`.
    pub jump: Option<String>,
    /// Free-form provider / region label, e.g. `Hetzner · FRA1`.
    pub label: Option<String>,
    /// Production servers get a red-tinted terminal and extra confirmations.
    pub production: bool,
}

impl Server {
    pub fn new(name: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            host: host.into(),
            port: 22,
            user: "root".into(),
            identity_file: None,
            jump: None,
            label: None,
            production: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    /// Listening on a public interface (0.0.0.0 / ::), not just localhost.
    pub public: bool,
    pub process: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    pub user: String,
    pub from: String,
    pub hours_ago: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Backups {
    #[default]
    Unknown,
    /// Databases found and none has a backup job.
    None,
    /// Backups exist but live with the same provider account as the server.
    SameAccount,
    /// Off-site backups found for every database.
    OffSite,
    /// No databases on this server.
    NotNeeded,
}

/// Everything one read-only SSH probe learned about a server.
/// Every field is optional so a partial probe still produces a useful card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Facts {
    pub os: Option<String>,
    pub disk_used_pct: Option<u8>,
    pub mem_used_pct: Option<u8>,
    pub updates_pending: Option<u32>,
    pub security_updates: Option<u32>,
    pub failed_units: Vec<String>,
    pub open_ports: Vec<OpenPort>,
    pub cert_days_left: Option<i32>,
    pub backups: Backups,
    pub last_login: Option<Login>,
    // sshd / hardening
    pub root_login: Option<bool>,
    pub password_auth: Option<bool>,
    pub firewall_active: Option<bool>,
    pub fail2ban_active: Option<bool>,
    pub auto_updates: Option<bool>,
    /// Who the probe ran as, and `Some(true)` when that is root. Whether a
    /// non-root user may sudo is only checked when a fix is run.
    pub user: Option<String>,
    pub can_sudo: Option<bool>,
    /// Debian or Ubuntu (apt-get), where the hardening fixes are supported.
    pub apt: bool,
    /// `sshd_config` includes `sshd_config.d/*.conf`.
    pub sshd_dropins: bool,
    /// Failed SSH logins in the last 24 hours, when the journal is readable.
    pub failed_logins_24h: Option<u32>,
}
