use crate::model::{Backups, Facts};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// What a finding is about, so the app can offer the matching fix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    RootLogin,
    PasswordAuth,
    Firewall,
    Fail2ban,
    AutoUpdates,
    PublicPort(u16),
    Cert,
    Backups,
    SecurityUpdates,
    FailedUnit(String),
    Disk,
    Memory,
    RecentRootLogin,
}

impl Kind {
    /// Fixed by the "Set the pins" hardening flow.
    pub fn is_pin(&self) -> bool {
        matches!(
            self,
            Kind::RootLogin
                | Kind::PasswordAuth
                | Kind::Firewall
                | Kind::Fail2ban
                | Kind::AutoUpdates
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: Kind,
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
    kind: Kind,
    severity: Severity,
    cost: u8,
    lcd: impl Into<String>,
    detail: impl Into<String>,
) {
    v.push(Finding {
        kind,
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
            Kind::RootLogin,
            Critical,
            18,
            "ROOT LOGIN ON",
            "SSH accepts logins as root.",
        );
    }
    if f.password_auth == Some(true) {
        push(
            &mut v,
            Kind::PasswordAuth,
            Critical,
            16,
            "PASSWORDS ON",
            "SSH accepts passwords, so bots can guess them.",
        );
    }
    if f.firewall_active == Some(false) {
        push(
            &mut v,
            Kind::Firewall,
            Warning,
            12,
            "NO FIREWALL",
            "No firewall is filtering inbound traffic.",
        );
    }
    if f.fail2ban_active == Some(false) {
        push(
            &mut v,
            Kind::Fail2ban,
            Info,
            6,
            "NO FAIL2BAN",
            match f.failed_logins_24h {
                Some(n) if n > 0 => format!("{n} failed SSH logins in 24h, and nothing bans them."),
                _ => "Repeated failed logins are not banned.".to_string(),
            },
        );
    }
    if f.auto_updates == Some(false) {
        push(
            &mut v,
            Kind::AutoUpdates,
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
            Kind::PublicPort(p.port),
            Critical,
            10,
            format!("PORT {} PUBLIC", p.port),
            format!("Port {} is open to the whole internet.", p.port),
        );
    }

    match f.cert_days_left {
        Some(d) if d < 0 => push(
            &mut v,
            Kind::Cert,
            Critical,
            10,
            format!("CERT EXPIRED {}D", -d),
            format!("The TLS certificate expired {} days ago.", -d),
        ),
        Some(d) if d < 14 => push(
            &mut v,
            Kind::Cert,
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
            Kind::Backups,
            Critical,
            10,
            "NO DB BACKUPS",
            "Databases here have no backup job.",
        ),
        Backups::SameAccount => push(
            &mut v,
            Kind::Backups,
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
            Kind::SecurityUpdates,
            Warning,
            cost,
            format!("{n} SECURITY UPDATES"),
            format!("{n} security updates are waiting."),
        );
    }

    for unit in &f.failed_units {
        push(
            &mut v,
            Kind::FailedUnit(unit.clone()),
            Warning,
            4,
            format!("{} FAILED", unit.to_uppercase()),
            format!("The {unit} service has failed."),
        );
    }

    if let Some(d) = f.disk_used_pct.filter(|&d| d >= 85) {
        push(
            &mut v,
            Kind::Disk,
            Warning,
            3,
            format!("DISK {d}%"),
            format!("The disk is {d}% full."),
        );
    }
    if let Some(m) = f.mem_used_pct.filter(|&m| m >= 90) {
        push(
            &mut v,
            Kind::Memory,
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
                Kind::RecentRootLogin,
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

/// How many checks could be run on these facts, and how many passed.
/// A check whose fact is unknown is not counted either way.
pub fn checks(f: &Facts) -> (usize, usize) {
    let a = assess(f);
    let has = |k: &dyn Fn(&Kind) -> bool| a.findings.iter().any(|x| k(&x.kind));
    let mut total = 0;
    let mut passed = 0;
    let mut check = |known: bool, failed: bool| {
        if known {
            total += 1;
            if !failed {
                passed += 1;
            }
        }
    };
    check(f.root_login.is_some(), has(&|k| *k == Kind::RootLogin));
    check(
        f.password_auth.is_some(),
        has(&|k| *k == Kind::PasswordAuth),
    );
    check(f.firewall_active.is_some(), has(&|k| *k == Kind::Firewall));
    check(f.fail2ban_active.is_some(), has(&|k| *k == Kind::Fail2ban));
    check(f.auto_updates.is_some(), has(&|k| *k == Kind::AutoUpdates));
    let scanned = f.os.is_some() || !f.open_ports.is_empty();
    check(scanned, has(&|k| matches!(k, Kind::PublicPort(_))));
    check(f.cert_days_left.is_some(), has(&|k| *k == Kind::Cert));
    check(
        !matches!(f.backups, Backups::Unknown),
        has(&|k| *k == Kind::Backups),
    );
    check(
        f.security_updates.is_some(),
        has(&|k| *k == Kind::SecurityUpdates),
    );
    check(scanned, has(&|k| matches!(k, Kind::FailedUnit(_))));
    check(f.disk_used_pct.is_some(), has(&|k| *k == Kind::Disk));
    check(f.mem_used_pct.is_some(), has(&|k| *k == Kind::Memory));
    check(
        f.last_login.is_some(),
        has(&|k| *k == Kind::RecentRootLogin),
    );
    (passed, total)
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
    fn checks_count_only_known_facts() {
        assert_eq!(checks(&Facts::default()), (0, 0));
        let (passed, total) = checks(&hardened());
        assert_eq!(passed, total);
        assert!(total >= 6);
        let mut f = hardened();
        f.root_login = Some(true);
        let (p2, t2) = checks(&f);
        assert_eq!((p2 + 1, t2), (passed, total));
    }

    #[test]
    fn findings_carry_their_kind() {
        let f = Facts {
            root_login: Some(true),
            ..Default::default()
        };
        let a = assess(&f);
        assert_eq!(a.findings[0].kind, Kind::RootLogin);
        assert!(a.findings[0].kind.is_pin());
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
