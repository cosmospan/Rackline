//! The fleet shown in the rack. Until a vault is unlocked this is a demo fleet,
//! the same six servers as the design, assessed by `rackline-core`.

use rackline_core::{assess, Assessment, Backups, Facts, Login, OpenPort, Server, Severity};

pub struct Unit {
    pub server: Server,
    pub facts: Facts,
    pub assessment: Assessment,
    /// Rack units of height (1U or 2U).
    pub height_u: u8,
}

impl Unit {
    pub fn status(&self) -> Severity {
        self.assessment.status()
    }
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
