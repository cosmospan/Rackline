use crate::model::{Backups, Facts};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    /// Short, upper-case text that fits on the faceplate LCD.
    pub lcd: String,
    /// One plain sentence for the inspector.
    pub detail: String,
    /// Points this finding costs the score.
    pub cost: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub score: u8,
    /// Worst first.
    pub findings: Vec<Finding>,
}

impl Assessment {
    pub fn worst(&self) -> Option<&Finding> {
        self.findings.first()
    }
    pub fn status(&self) -> Severity {
        self.worst().map(|f| f.severity).unwrap_or(Severity::Info)
    }
}

/// Ports that are fine to expose to the internet on a typical VPS.
const EXPECTED_PUBLIC: &[u16] = &[22, 80, 443];

fn push(
    v: &mut Vec<Finding>,
    severity: Severity,
    cost: u8,
    lcd: impl Into<String>,
    detail: impl Into<String>,
) {
    v.push(Finding {
        severity,
        cost,
        lcd: lcd.into(),
        detail: detail.into(),
    });
}

/// Turn probe facts into findings and a 0-100 score. Pure and deterministic,
/// so the same facts always give the same rack.
pub fn assess(f: &Facts) -> Assessment {
    use Severity::*;
    let mut v = Vec::new();

    if f.root_login == Some(true) {
        push(
            &mut v,
            Critical,
            18,
            "ROOT LOGIN ON",
            "SSH accepts logins as root.",
        );
    }
    if f.password_auth == Some(true) {
        push(
            &mut v,
            Critical,
            16,
            "PASSWORDS ON",
            "SSH accepts passwords, so bots can guess them.",
        );
    }
    if f.firewall_active == Some(false) {
        push(
            &mut v,
            Warning,
            12,
            "NO FIREWALL",
            "No firewall is filtering inbound traffic.",
        );
    }
    if f.fail2ban_active == Some(false) {
        push(
            &mut v,
            Info,
            6,
            "NO FAIL2BAN",
            "Repeated failed logins are not banned.",
        );
    }
    if f.auto_updates == Some(false) {
        push(
            &mut v,
            Info,
            5,
            "NO AUTO UPDATES",
            "Security updates are not installed automatically.",
        );
    }

    for p in f
        .open_ports
        .iter()
        .filter(|p| p.public && !EXPECTED_PUBLIC.contains(&p.port))
    {
        push(
            &mut v,
            Critical,
            10,
            format!("PORT {} PUBLIC", p.port),
            format!("Port {} is open to the whole internet.", p.port),
        );
    }

    match f.cert_days_left {
        Some(d) if d < 0 => push(
            &mut v,
            Critical,
            10,
            format!("CERT EXPIRED {}D", -d),
            format!("The TLS certificate expired {} days ago.", -d),
        ),
        Some(d) if d < 14 => push(
            &mut v,
            Warning,
            3,
            format!("CERT {d}D"),
            format!("The TLS certificate expires in {d} days."),
        ),
        _ => {}
    }

    match f.backups {
        Backups::None => push(
            &mut v,
            Critical,
            10,
            "NO DB BACKUPS",
            "Databases here have no backup job.",
        ),
        Backups::SameAccount => push(
            &mut v,
            Warning,
            4,
            "BACKUP SAME ACCOUNT",
            "Backups live with the same provider account as the server.",
        ),
        _ => {}
    }

    if let Some(n) = f.security_updates.filter(|&n| n > 0) {
        let cost = if n >= 5 { 6 } else { 3 };
        push(
            &mut v,
            Warning,
            cost,
            format!("{n} SECURITY UPDATES"),
            format!("{n} security updates are waiting."),
        );
    }

    for unit in &f.failed_units {
        push(
            &mut v,
            Warning,
            4,
            format!("{} FAILED", unit.to_uppercase()),
            format!("The {unit} service has failed."),
        );
    }

    if let Some(d) = f.disk_used_pct.filter(|&d| d >= 85) {
        push(
            &mut v,
            Warning,
            3,
            format!("DISK {d}%"),
            format!("The disk is {d}% full."),
        );
    }
    if let Some(m) = f.mem_used_pct.filter(|&m| m >= 90) {
        push(
            &mut v,
            Warning,
            2,
            format!("RAM {m}%"),
            format!("Memory is {m}% used."),
        );
    }

    if let Some(l) = &f.last_login {
        if l.user == "root" && l.hours_ago < 24 {
            push(
                &mut v,
                Warning,
                2,
                format!("ROOT LOGIN {}H AGO", l.hours_ago),
                format!("root logged in from {} {}h ago.", l.from, l.hours_ago),
            );
        }
    }

    // Worst first: severity, then cost.
    v.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.cost.cmp(&a.cost)));
    let lost: u32 = v.iter().map(|f| f.cost as u32).sum();
    let score = 100u32.saturating_sub(lost) as u8;
    Assessment { score, findings: v }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Login, OpenPort};

    fn hardened() -> Facts {
        Facts {
            root_login: Some(false),
            password_auth: Some(false),
            firewall_active: Some(true),
            fail2ban_active: Some(true),
            auto_updates: Some(true),
            open_ports: vec![OpenPort {
                port: 22,
                public: true,
                process: Some("sshd".into()),
            }],
            backups: Backups::OffSite,
            ..Default::default()
        }
    }

    #[test]
    fn hardened_server_scores_100() {
        let a = assess(&hardened());
        assert_eq!(a.score, 100);
        assert!(a.findings.is_empty());
        assert_eq!(a.status(), Severity::Info);
    }

    #[test]
    fn unknown_facts_do_not_cost_points() {
        // A probe that could not read anything must not invent problems.
        assert_eq!(assess(&Facts::default()).score, 100);
    }

    #[test]
    fn fresh_vps_matches_the_pins_screen() {
        // A default Ubuntu VPS: root + passwords on, no firewall, no fail2ban, no auto updates.
        let f = Facts {
            root_login: Some(true),
            password_auth: Some(true),
            firewall_active: Some(false),
            fail2ban_active: Some(false),
            auto_updates: Some(false),
            ..Default::default()
        };
        let a = assess(&f);
        // 18 + 16 + 12 + 6 + 5 = 57 lost, the same pins shown in the design.
        assert_eq!(a.score, 43);
        assert_eq!(a.worst().unwrap().lcd, "ROOT LOGIN ON");
    }

    #[test]
    fn staging_old_is_critical_and_sorted_worst_first() {
        let f = Facts {
            open_ports: vec![
                OpenPort {
                    port: 22,
                    public: true,
                    process: None,
                },
                OpenPort {
                    port: 3306,
                    public: true,
                    process: Some("mysqld".into()),
                },
                OpenPort {
                    port: 5432,
                    public: false,
                    process: Some("postgres".into()),
                },
            ],
            cert_days_left: Some(-2),
            backups: Backups::None,
            last_login: Some(Login {
                user: "root".into(),
                from: "45.12.0.9".into(),
                hours_ago: 3,
            }),
            ..hardened()
        };
        let a = assess(&f);
        assert_eq!(a.status(), Severity::Critical);
        assert!(a.findings.iter().any(|x| x.lcd == "PORT 3306 PUBLIC"));
        assert!(
            !a.findings.iter().any(|x| x.lcd.contains("5432")),
            "localhost-only ports are fine"
        );
        assert!(a
            .findings
            .windows(2)
            .all(|w| w[0].severity >= w[1].severity));
    }

    #[test]
    fn score_never_underflows() {
        let mut f = Facts {
            root_login: Some(true),
            password_auth: Some(true),
            firewall_active: Some(false),
            ..Default::default()
        };
        f.open_ports = (1000..1020)
            .map(|p| OpenPort {
                port: p,
                public: true,
                process: None,
            })
            .collect();
        assert_eq!(assess(&f).score, 0);
    }
}
