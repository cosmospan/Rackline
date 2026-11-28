//! The fleet shown in the rack.
//!
//! Servers come from `~/.ssh/config` and are scanned over SSH when the app
//! starts. With no config (or `RACKLINE_DEMO=1`) the rack shows a demo fleet,
//! the same six servers as the design, assessed by `rackline-core`.

use rackline_core::{assess, Assessment, Backups, Facts, Login, OpenPort, Server, Severity};

/// Where a unit's numbers come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    /// Made-up demo data.
    Demo,
    /// Imported, scan not finished yet.
    Pending,
    /// Facts came from a real read-only probe.
    Done,
    /// The scan failed; the message says why in plain words.
    Failed(String),
}

pub struct Unit {
    pub server: Server,
    pub facts: Facts,
    pub assessment: Assessment,
    /// Rack units of height (1U or 2U).
    pub height_u: u8,
    pub scan: Scan,
}

impl Unit {
    pub fn status(&self) -> Severity {
        match self.scan {
            Scan::Failed(_) => Severity::Critical,
            Scan::Pending => Severity::Info,
            _ => self.assessment.status(),
        }
    }

    pub fn is_demo(&self) -> bool {
        self.scan == Scan::Demo
    }

    /// Store a fresh probe result.
    pub fn scanned(&mut self, facts: Facts) {
        self.assessment = assess(&facts);
        self.facts = facts;
        self.scan = Scan::Done;
    }
}

/// Servers from `~/.ssh/config`, in file order, or `None` when there are none
/// (or the demo was asked for).
pub fn from_ssh_config() -> Option<Vec<Unit>> {
    if std::env::var("RACKLINE_DEMO").is_ok_and(|v| v == "1") {
        return None;
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let text = std::fs::read_to_string(std::path::Path::new(&home).join(".ssh/config")).ok()?;
    let units: Vec<Unit> = rackline_import::parse_ssh_config(&text)
        .into_iter()
        .filter(|c| c.selected)
        .map(|c| Unit {
            server: c.server,
            facts: Facts::default(),
            assessment: Assessment {
                score: 0,
                findings: vec![],
            },
            height_u: 1,
            scan: Scan::Pending,
        })
        .collect();
    (!units.is_empty()).then_some(units)
}

fn port(p: u16, public: bool) -> OpenPort {
    OpenPort {
        port: p,
        public,
        process: None,
    }
}

fn hardened() -> Facts {
    Facts {
        root_login: Some(false),
        password_auth: Some(false),
        firewall_active: Some(true),
        fail2ban_active: Some(true),
        auto_updates: Some(true),
        ..Default::default()
    }
}

fn unit(name: &str, host: &str, label: &str, prod: bool, height_u: u8, facts: Facts) -> Unit {
    let mut server = Server::new(name, host);
    server.user = "deploy".into();
    server.label = Some(label.into());
    server.production = prod;
    let assessment = assess(&facts);
    Unit {
        server,
        facts,
        assessment,
        height_u,
        scan: Scan::Demo,
    }
}

pub fn demo() -> Vec<Unit> {
    let mut v = vec![
        unit(
            "staging-old",
            "203.0.113.42",
            "DO · NYC1",
            false,
            1,
            Facts {
                disk_used_pct: Some(71),
                mem_used_pct: Some(48),
                security_updates: Some(9),
                updates_pending: Some(23),
                open_ports: vec![
                    port(22, true),
                    port(80, true),
                    port(3306, true),
                    port(8080, true),
                ],
                cert_days_left: Some(-2),
                backups: Backups::None,
                last_login: Some(Login {
                    user: "root".into(),
                    from: "45.12.x.x".into(),
                    hours_ago: 3,
                }),
                root_login: Some(true),
                password_auth: Some(true),
                ..Default::default()
            },
        ),
        unit(
            "prod-api-01",
            "49.12.0.10",
            "HETZNER · FRA1",
            true,
            1,
            Facts {
                disk_used_pct: Some(89),
                mem_used_pct: Some(64),
                security_updates: Some(2),
                updates_pending: Some(4),
                failed_units: vec!["worker".into()],
                open_ports: vec![port(22, true), port(443, true)],
                cert_days_left: Some(41),
                backups: Backups::SameAccount,
                ..hardened()
            },
        ),
        unit(
            "db-primary",
            "10.0.0.5",
            "HETZNER · 2U",
            true,
            2,
            Facts {
                disk_used_pct: Some(62),
                mem_used_pct: Some(91),
                security_updates: Some(3),
                updates_pending: Some(6),
                open_ports: vec![port(22, true), port(5432, false)],
                backups: Backups::SameAccount,
                ..hardened()
            },
        ),
        unit(
            "prod-api-02",
            "49.12.0.11",
            "HETZNER · FRA1",
            true,
            1,
            Facts {
                disk_used_pct: Some(44),
                mem_used_pct: Some(52),
                open_ports: vec![port(22, true), port(443, true)],
                cert_days_left: Some(41),
                backups: Backups::OffSite,
                ..hardened()
            },
        ),
        unit(
            "worker-queue",
            "188.166.0.7",
            "DO · AMS3",
            false,
            1,
            Facts {
                disk_used_pct: Some(38),
                mem_used_pct: Some(71),
                updates_pending: Some(1),
                open_ports: vec![port(22, true)],
                backups: Backups::NotNeeded,
                ..hardened()
            },
        ),
        unit(
            "indie-blog",
            "95.217.0.3",
            "HETZNER · HEL1",
            false,
            1,
            Facts {
                disk_used_pct: Some(22),
                mem_used_pct: Some(31),
                open_ports: vec![port(22, true), port(80, true), port(443, true)],
                cert_days_left: Some(9),
                backups: Backups::OffSite,
                ..hardened()
            },
        ),
    ];
    // Riskiest on top: worst severity, then lowest score.
    v.sort_by(|a, b| {
        b.status()
            .cmp(&a.status())
            .then(a.assessment.score.cmp(&b.assessment.score))
    });
    v
}
