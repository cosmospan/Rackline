use rackline_core::{Facts, Login, OpenPort};

/// The only thing Rackline runs on a server during a check. Read-only, no
/// sudo, no files written. Every line it prints is `key=value`.
pub const PROBE: &str = r#"LC_ALL=C; export LC_ALL
. /etc/os-release 2>/dev/null && echo "os=$PRETTY_NAME"
df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5);print "disk="$5}'
free 2>/dev/null | awk '/^Mem:/{printf "mem=%d\n",($3*100)/$2}'
if command -v apt >/dev/null 2>&1; then
  apt list --upgradable 2>/dev/null | awk '/upgradable/{n++; if($0~/-security/)s++} END{print "updates="n+0; print "security="s+0}'
fi
systemctl --failed --no-legend --plain 2>/dev/null | awk '{sub(".service","",$1); print "failed="$1}'
ss -Hltnp 2>/dev/null | awk '{print "listen="$4" "$6}'
[ "$(id -u)" = 0 ] && sshd -T 2>/dev/null | awk '$1=="permitrootlogin"||$1=="passwordauthentication"{print "sshd_"$1"="$2}'
[ -r /etc/ssh/sshd_config ] && echo sshd_read=1
cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk 'tolower($1)=="permitrootlogin"||tolower($1)=="passwordauthentication"{print "sshd_"tolower($1)"="tolower($2)}'
for s in ufw firewalld nftables fail2ban unattended-upgrades; do echo "svc_$s=$(systemctl is-active $s 2>/dev/null)"; done
last -n 1 -i -w --time-format iso 2>/dev/null | awk 'NR==1 && $1!="" && $1!="wtmp"{print $1" "$3" "$4}' | { read -r u h ts || exit 0; t=$(date -d "$ts" +%s 2>/dev/null) && echo "last=$u $h $(( ($(date +%s) - t) / 3600 ))" || echo "last=$u $h"; }
echo "user=$(id -un)"
[ "$(id -u)" = 0 ] && echo admin=1
command -v apt-get >/dev/null 2>&1 && echo pkg=apt
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config 2>/dev/null && echo sshd_dropins=1
if [ "$(id -u)" = 0 ] || id -nG 2>/dev/null | grep -qwE 'adm|systemd-journal'; then
  echo "failed_logins=$(journalctl -u ssh -u sshd --since '24 hours ago' --no-pager -q 2>/dev/null | grep -cE 'Failed password|Invalid user')"
fi
"#;

fn pct(v: &str) -> Option<u8> {
    v.trim().parse::<u32>().ok().map(|n| n.min(100) as u8)
}

/// Parse probe output. Unknown keys and junk lines are ignored, so newer
/// probes and odd servers never break the parser.
pub fn parse_probe(out: &str) -> Facts {
    let mut f = Facts::default();
    let mut firewall_seen = None;
    for line in out.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        // An empty service state means systemctl is missing: unknown, not "off".
        if k.starts_with("svc_") && v.is_empty() {
            continue;
        }
        match k.trim() {
            "os" => f.os = Some(v.trim_matches('"').to_string()),
            "disk" => f.disk_used_pct = pct(v),
            "mem" => f.mem_used_pct = pct(v),
            "updates" => f.updates_pending = v.parse().ok(),
            "security" => f.security_updates = v.parse().ok(),
            "failed" if !v.is_empty() => f.failed_units.push(v.to_string()),
            "listen" => {
                let mut parts = v.split_whitespace();
                let at = parts.next().unwrap_or("");
                // `users:(("nginx",pid=1,fd=6))`, only shown for our own processes.
                let process = parts
                    .next()
                    .and_then(|u| u.split("((\"").nth(1))
                    .and_then(|u| u.split('"').next())
                    .filter(|n| !n.is_empty())
                    .map(str::to_string);
                if let Some((addr, port)) = at.rsplit_once(':') {
                    if let Ok(port) = port.parse::<u16>() {
                        let addr = addr.trim_matches(|c| c == '[' || c == ']');
                        let local = addr.starts_with("127.")
                            || addr == "::1"
                            || addr.starts_with("localhost");
                        if !f
                            .open_ports
                            .iter()
                            .any(|p| p.port == port && p.public == !local)
                        {
                            f.open_ports.push(OpenPort {
                                port,
                                public: !local,
                                process: process.clone(),
                            });
                        }
                    }
                }
            }
            // sshd: first value wins, like sshd itself.
            "sshd_permitrootlogin" if f.root_login.is_none() => {
                // "prohibit-password" and "without-password" still block password logins as root.
                f.root_login = Some(v == "yes");
            }
            "sshd_passwordauthentication" if f.password_auth.is_none() => {
                f.password_auth = Some(v == "yes")
            }
            "svc_ufw" | "svc_firewalld" | "svc_nftables" => {
                firewall_seen = Some(firewall_seen.unwrap_or(false) || v == "active");
            }
            "svc_fail2ban" => f.fail2ban_active = Some(v == "active"),
            "svc_unattended-upgrades" => f.auto_updates = Some(v == "active"),
            "user" if !v.is_empty() => f.user = Some(v.to_string()),
            "admin" => f.can_sudo = Some(v == "1"),
            "pkg" => f.apt = v == "apt",
            "sshd_dropins" => f.sshd_dropins = v == "1",
            "failed_logins" => f.failed_logins_24h = v.parse().ok(),
            "last" => {
                let mut it = v.split_whitespace();
                if let (Some(user), Some(from)) = (it.next(), it.next()) {
                    f.last_login = Some(Login {
                        user: user.into(),
                        from: from.into(),
                        // u32::MAX when the server could not tell the time.
                        hours_ago: it.next().and_then(|h| h.parse().ok()).unwrap_or(u32::MAX),
                    });
                }
            }
            _ => {}
        }
    }
    f.firewall_active = firewall_seen;
    // Not set anywhere: OpenSSH's own defaults apply.
    if out.lines().any(|l| l == "sshd_read=1") {
        f.root_login.get_or_insert(false);
        f.password_auth.get_or_insert(true);
    }
    // OpenSSH defaults when the config does not say.
    if f.password_auth.is_none() && f.os.is_some() {
        f.password_auth = Some(true);
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use rackline_core::assess;

    const FRESH_UBUNTU: &str = r#"os="Ubuntu 24.04.1 LTS"
disk=71
mem=48
updates=23
security=9
failed=worker
listen=0.0.0.0:22
listen=[::]:22
listen=0.0.0.0:3306 users:(("mysqld",pid=812,fd=21))
listen=127.0.0.1:5432
listen=[::1]:6379
sshd_permitrootlogin=yes
sshd_passwordauthentication=yes
sshd_passwordauthentication=no
svc_ufw=inactive
svc_firewalld=inactive
svc_nftables=inactive
svc_fail2ban=inactive
svc_unattended-upgrades=inactive
last=root 45.12.0.9 3
user=root
admin=1
pkg=apt
sshd_dropins=1
failed_logins=812
garbage line
weird=
"#;

    #[test]
    fn parses_a_fresh_vps() {
        let f = parse_probe(FRESH_UBUNTU);
        assert_eq!(f.user.as_deref(), Some("root"));
        assert_eq!(f.can_sudo, Some(true));
        assert!(f.apt && f.sshd_dropins);
        assert_eq!(f.failed_logins_24h, Some(812));
        assert_eq!(f.os.as_deref(), Some("Ubuntu 24.04.1 LTS"));
        assert_eq!((f.disk_used_pct, f.mem_used_pct), (Some(71), Some(48)));
        assert_eq!((f.updates_pending, f.security_updates), (Some(23), Some(9)));
        assert_eq!(f.failed_units, ["worker"]);
        assert_eq!(f.root_login, Some(true));
        assert_eq!(
            f.password_auth,
            Some(true),
            "first PasswordAuthentication wins"
        );
        assert_eq!(f.firewall_active, Some(false));
        assert_eq!(f.fail2ban_active, Some(false));
        assert_eq!(f.last_login.as_ref().unwrap().user, "root");
        assert_eq!(f.last_login.as_ref().unwrap().hours_ago, 3);
    }

    #[test]
    fn separates_public_and_localhost_ports() {
        let f = parse_probe(FRESH_UBUNTU);
        let public: Vec<u16> = f
            .open_ports
            .iter()
            .filter(|p| p.public)
            .map(|p| p.port)
            .collect();
        let local: Vec<u16> = f
            .open_ports
            .iter()
            .filter(|p| !p.public)
            .map(|p| p.port)
            .collect();
        assert_eq!(
            public,
            [22, 3306],
            "v4 and v6 listeners on 22 collapse to one"
        );
        assert_eq!(local, [5432, 6379]);
        let mysql = f.open_ports.iter().find(|p| p.port == 3306).unwrap();
        assert_eq!(mysql.process.as_deref(), Some("mysqld"));
        assert_eq!(f.open_ports[0].process, None, "no users: field, no name");
    }

    #[test]
    fn any_active_firewall_counts() {
        let f = parse_probe("svc_ufw=inactive\nsvc_nftables=active\n");
        assert_eq!(f.firewall_active, Some(true));
    }

    #[test]
    fn missing_systemctl_is_unknown() {
        let f = parse_probe("svc_ufw=\nsvc_fail2ban=\n");
        assert_eq!((f.firewall_active, f.fail2ban_active), (None, None));
    }

    #[test]
    fn sshd_defaults_apply_when_nothing_is_set() {
        let f = parse_probe("sshd_read=1\n");
        assert_eq!(f.root_login, Some(false));
        assert_eq!(f.password_auth, Some(true));
        assert_eq!(parse_probe("").root_login, None);
    }

    #[test]
    fn prohibit_password_is_not_root_login() {
        let f = parse_probe("sshd_permitrootlogin=prohibit-password\n");
        assert_eq!(f.root_login, Some(false));
    }

    #[test]
    fn probe_output_feeds_the_score() {
        let a = assess(&parse_probe(FRESH_UBUNTU));
        assert!(
            a.score < 40,
            "a fresh, exposed VPS should score low, got {}",
            a.score
        );
        assert_eq!(a.worst().unwrap().lcd, "ROOT LOGIN ON");
    }

    #[test]
    fn empty_output_means_unknown_not_bad() {
        assert_eq!(assess(&parse_probe("")).score, 100);
    }

    #[test]
    fn probe_is_read_only() {
        // Guard rail: the probe must never escalate or write.
        let script = PROBE
            .replace("2>/dev/null", "")
            .replace(">/dev/null", "")
            .replace("2>&1", "");
        for bad in ["sudo", " rm ", ">", "tee ", "chmod", "curl", "wget"] {
            assert!(!script.contains(bad), "probe contains {bad:?}");
        }
    }
}
