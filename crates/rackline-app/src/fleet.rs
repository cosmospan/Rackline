//! The fleet shown in the rack.
//!
//! Servers come from the vault (imported from `~/.ssh/config` on first run)
//! and are scanned over SSH once it is unlocked. `RACKLINE_DEMO=1` shows a
//! demo fleet instead, the same six servers as the design.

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
    /// Live CPU use, 0–100, once stats arrive (or demo data).
    pub cpu_pct: Option<u8>,
    /// Plan or machine model, shown on 2U name plates.
    pub model: Option<String>,
    /// Populated drive sleds on the faceplate.
    pub drives: u8,
    /// Slotted vent instead of the round-hole mesh.
    pub slot_vent: bool,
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

/// Units for servers loaded from the vault, all waiting for their first scan.
pub fn from_servers(servers: &[Server]) -> Vec<Unit> {
    servers.iter().cloned().map(pending).collect()
}

/// A freshly added server that has not been scanned yet.
pub fn pending(server: Server) -> Unit {
    Unit {
        server,
        facts: Facts::default(),
        assessment: Assessment {
            score: 0,
            findings: vec![],
        },
        height_u: 1,
        scan: Scan::Pending,
        cpu_pct: None,
        model: None,
        drives: 2,
        slot_vent: false,
    }
}

fn port(p: u16, public: bool, name: &str) -> OpenPort {
    OpenPort {
        port: p,
        public,
        process: Some(name.into()),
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

struct Look {
    cpu: u8,
    model: &'static str,
    drives: u8,
    slot_vent: bool,
}

fn look(cpu: u8, model: &'static str, drives: u8) -> Look {
    Look {
        cpu,
        model,
        drives,
        slot_vent: false,
    }
}

fn unit(
    name: &str,
    host: &str,
    label: &str,
    prod: bool,
    height_u: u8,
    lk: Look,
    facts: Facts,
) -> Unit {
    let mut server = Server::new(name, host);
    server.user = "deploy".into();
    server.label = Some(label.into());
    server.production = prod;
    let mut facts = facts;
    // Every demo box is a Debian/Ubuntu VPS with sshd_config.d.
    facts.apt = true;
    facts.sshd_dropins = true;
    if facts.user.as_deref() == Some("root") {
        server.user = "root".into();
    }
    let assessment = assess(&facts);
    Unit {
        server,
        facts,
        assessment,
        height_u,
        scan: Scan::Demo,
        cpu_pct: Some(lk.cpu),
        model: Some(lk.model.into()),
        drives: lk.drives,
        slot_vent: lk.slot_vent,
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
            look(34, "s-2vcpu-4gb", 2),
            Facts {
                disk_used_pct: Some(71),
                mem_used_pct: Some(48),
                security_updates: Some(9),
                updates_pending: Some(23),
                open_ports: vec![
                    port(22, true, "sshd"),
                    port(80, true, "nginx"),
                    port(3306, true, "mysqld"),
                    port(8080, true, "java"),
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
                firewall_active: Some(true),
                fail2ban_active: Some(false),
                auto_updates: Some(true),
                failed_logins_24h: Some(3412),
                user: Some("root".into()),
                ..Default::default()
            },
        ),
        unit(
            "prod-api-01",
            "49.12.0.10",
            "HETZNER · FRA1",
            true,
            1,
            look(62, "CPX31", 3),
            Facts {
                disk_used_pct: Some(89),
                mem_used_pct: Some(64),
                security_updates: Some(2),
                updates_pending: Some(4),
                failed_units: vec!["worker".into()],
                open_ports: vec![
                    port(22, true, "sshd"),
                    port(443, true, "nginx"),
                    port(8000, false, "gunicorn"),
                    port(6379, false, "redis-server"),
                ],
                cert_days_left: Some(41),
                backups: Backups::SameAccount,
                ..hardened()
            },
        ),
        unit(
            "db-primary",
            "10.0.0.5",
            "HETZNER · FSN1",
            true,
            2,
            look(41, "AX52 · 2U", 10),
            Facts {
                disk_used_pct: Some(62),
                mem_used_pct: Some(91),
                security_updates: Some(3),
                updates_pending: Some(6),
                open_ports: vec![port(22, true, "sshd"), port(5432, false, "postgres")],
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
            look(28, "CPX31", 2),
            Facts {
                disk_used_pct: Some(44),
                mem_used_pct: Some(52),
                open_ports: vec![
                    port(22, true, "sshd"),
                    port(443, true, "nginx"),
                    port(8000, false, "gunicorn"),
                ],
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
            Look {
                slot_vent: true,
                ..look(55, "s-4vcpu-8gb", 2)
            },
            Facts {
                disk_used_pct: Some(38),
                mem_used_pct: Some(71),
                updates_pending: Some(1),
                open_ports: vec![port(22, true, "sshd"), port(6379, false, "redis-server")],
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
            look(6, "CX22", 1),
            Facts {
                disk_used_pct: Some(22),
                mem_used_pct: Some(31),
                open_ports: vec![
                    port(22, true, "sshd"),
                    port(80, true, "caddy"),
                    port(443, true, "caddy"),
                ],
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
