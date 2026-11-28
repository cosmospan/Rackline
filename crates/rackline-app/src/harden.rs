//! "Set the pins": the hardening fixes behind design 06, and the one-off fixes
//! offered on the Security screen.
//!
//! Every change is a plain shell script that you can read before it runs.
//! Hardening is made safe the same way a careful admin would do it by hand:
//!
//! 1. back up every file it touches into `/var/backups/rackline/<time>/`,
//! 2. arm an automatic undo that restores those backups in 90 seconds,
//! 3. apply the change, validating `sshd -t` before reloading SSH,
//! 4. open a second, fresh SSH session; only if that works is the undo
//!    cancelled. If you are locked out, the server undoes it by itself.

use rackline_core::{assess, Facts, Kind, Server};

/// Seconds before the automatic undo restores the backups.
pub const UNDO_AFTER: u32 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pin {
    NoRoot,
    KeysOnly,
    Firewall,
    Fail2ban,
    AutoUpdates,
}

pub const PINS: [Pin; 5] = [
    Pin::NoRoot,
    Pin::KeysOnly,
    Pin::Firewall,
    Pin::Fail2ban,
    Pin::AutoUpdates,
];

/// The user Rackline creates when you log in as root.
pub const ADMIN_USER: &str = "deploy";

impl Pin {
    pub fn title(self) -> &'static str {
        match self {
            Pin::NoRoot => "No root login",
            Pin::KeysOnly => "Keys only",
            Pin::Firewall => "Firewall",
            Pin::Fail2ban => "fail2ban",
            Pin::AutoUpdates => "Automatic security updates",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Pin::NoRoot => "no root",
            Pin::KeysOnly => "keys only",
            Pin::Firewall => "firewall",
            Pin::Fail2ban => "fail2ban",
            Pin::AutoUpdates => "updates",
        }
    }

    /// One plain line on what the pin does, for this server.
    pub fn detail(self, s: &Server, f: &Facts) -> String {
        match self {
            Pin::NoRoot if s.user == "root" => format!(
                "Creates \"{ADMIN_USER}\" with your current key and sudo, then PermitRootLogin no."
            ),
            Pin::NoRoot => "Sets PermitRootLogin no. You keep logging in as yourself.".into(),
            Pin::KeysOnly => "Turns off password and keyboard-interactive login.".into(),
            Pin::Firewall => {
                let ports = allowed_ports(s, f);
                format!(
                    "UFW: deny inbound except {}.",
                    join_and(&ports.iter().map(|p| p.to_string()).collect::<Vec<_>>())
                )
            }
            Pin::Fail2ban => "5 bad tries in 10 min, then a 1 hour ban.".into(),
            Pin::AutoUpdates => "unattended-upgrades, reboot at 04:00 only if needed.".into(),
        }
    }

    /// Is this pin already in place according to the last scan?
    pub fn is_set(self, f: &Facts) -> Option<bool> {
        match self {
            Pin::NoRoot => f.root_login.map(|v| !v),
            Pin::KeysOnly => f.password_auth.map(|v| !v),
            Pin::Firewall => f.firewall_active,
            Pin::Fail2ban => f.fail2ban_active,
            Pin::AutoUpdates => f.auto_updates,
        }
    }

    /// The facts as they will be once this pin is set.
    fn apply(self, f: &mut Facts) {
        match self {
            Pin::NoRoot => f.root_login = Some(false),
            Pin::KeysOnly => f.password_auth = Some(false),
            Pin::Firewall => {
                f.firewall_active = Some(true);
                // Closing everything but SSH and the web stops public ports.
                for p in f.open_ports.iter_mut() {
                    if p.public && !matches!(p.port, 22 | 80 | 443) {
                        p.public = false;
                    }
                }
            }
            Pin::Fail2ban => f.fail2ban_active = Some(true),
            Pin::AutoUpdates => f.auto_updates = Some(true),
        }
    }

    /// The files it writes, and whether each is new.
    pub fn files(self) -> &'static [(&'static str, bool)] {
        match self {
            Pin::NoRoot | Pin::KeysOnly => &[("/etc/ssh/sshd_config.d/10-rackline.conf", true)],
            Pin::Firewall => &[("/etc/ufw/user.rules", false)],
            Pin::Fail2ban => &[("/etc/fail2ban/jail.local", true)],
            Pin::AutoUpdates => &[("/etc/apt/apt.conf.d/52rackline-unattended", true)],
        }
    }
}

fn join_and(v: &[String]) -> String {
    match v {
        [] => String::new(),
        [a] => a.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Ports the firewall keeps open: SSH, plus 80/443 when something listens.
pub fn allowed_ports(s: &Server, f: &Facts) -> Vec<u16> {
    let mut v = vec![s.port];
    for p in [80u16, 443] {
        if f.open_ports.iter().any(|o| o.port == p && o.public) && !v.contains(&p) {
            v.push(p);
        }
    }
    v
}

/// Points each pin is worth on this server: the score it gives back.
pub fn points(pin: Pin, f: &Facts) -> u8 {
    let before = assess(f).score;
    let mut g = f.clone();
    pin.apply(&mut g);
    assess(&g).score.saturating_sub(before)
}

/// Score now and the score with these pins set.
pub fn score_with(f: &Facts, pins: &[Pin]) -> (u8, u8) {
    let mut g = f.clone();
    for p in pins {
        p.apply(&mut g);
    }
    (assess(f).score, assess(&g).score)
}

/// Why a pin cannot be offered on this server, if it cannot.
pub fn unsupported(pin: Pin, f: &Facts) -> Option<&'static str> {
    match pin {
        Pin::Firewall | Pin::Fail2ban | Pin::AutoUpdates if !f.apt => {
            Some("Debian and Ubuntu only for now")
        }
        _ => None,
    }
}

/// Run a script as root: directly when we are root, else via `sudo -n`.
/// The script travels base64-encoded, so no quoting can break it.
pub fn as_root(script: &str, user: &str) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(script);
    if user == "root" {
        format!("echo {b64} | base64 -d | bash")
    } else {
        format!("echo {b64} | base64 -d | sudo -n bash")
    }
}

/// Reload sshd without dropping open sessions: systemd first, then SysV and
/// OpenRC, then a HUP to the listener named in its pid file (never to the
/// per-session processes).
const RELOAD: &str = "{ systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || rc-service sshd reload 2>/dev/null || { [ -s /run/sshd.pid ] && kill -HUP \"$(cat /run/sshd.pid)\"; }; }";

/// The hardening script for these pins. It prints `backup=…`, `undo=…`
/// and `applied=1` lines the app reads back.
pub fn script(pins: &[Pin], s: &Server, f: &Facts) -> String {
    let mut out = r#"set -eu
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
TS=$(date +%Y%m%d-%H%M%S)
B=/var/backups/rackline/$TS
mkdir -p "$B"; chmod 700 /var/backups/rackline "$B"
for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/10-rackline.conf /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/ufw.conf /etc/fail2ban/jail.local /etc/apt/apt.conf.d/52rackline-unattended /etc/apt/apt.conf.d/20auto-upgrades; do
  if [ -e "$f" ]; then mkdir -p "$B$(dirname "$f")"; cp -a "$f" "$B$f"; else echo "$f" >> "$B/new-files"; fi
done
UFW_WAS=$(ufw status 2>/dev/null | awk 'NR==1{print $2}')
F2B_WAS=$(systemctl is-active fail2ban 2>/dev/null || true)
cat > "$B/undo.sh" <<UNDO
#!/bin/sh
# Rackline undo for $TS: put every file back as it was. Runs once at most, so
# a timer that fires after an earlier undo never touches later changes.
[ -f "$B/state" ] && exit 0
cd "$B" && find etc -type f | while read -r f; do cp -a "\$f" "/\$f"; done
[ -f "$B/new-files" ] && while read -r f; do rm -f "\$f"; done < "$B/new-files"
[ "$UFW_WAS" = "active" ] || ufw --force disable >/dev/null 2>&1 || true
[ "$F2B_WAS" = "active" ] || systemctl disable --now fail2ban >/dev/null 2>&1 || true
{RELOAD} || true
echo undone > "$B/state"
UNDO
chmod 700 "$B/undo.sh"
"#
    // undo.sh is an unquoted heredoc: keep `$` for when it runs.
    .replace("{RELOAD}", &RELOAD.replace('$', "\\$"));
    out.push_str(&format!(
        r#"# systemd-run can be installed on hosts where systemd is not running.
if command -v systemd-run >/dev/null 2>&1 && systemd-run --quiet --on-active={UNDO_AFTER} --unit="rackline-undo-$TS" /bin/sh "$B/undo.sh" 2>/dev/null; then
  echo "undo=systemd:rackline-undo-$TS"
else
  nohup sh -c "sleep {UNDO_AFTER}; [ -f '$B/keep' ] || sh '$B/undo.sh'" >/dev/null 2>&1 &
  echo "undo=file:$B/keep"
fi
echo "backup=$B"
"#
    ));

    let sshd: Vec<&str> = pins
        .iter()
        .filter_map(|p| match p {
            Pin::NoRoot => Some("PermitRootLogin no"),
            Pin::KeysOnly => Some(
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no",
            ),
            _ => None,
        })
        .collect();

    if pins.contains(&Pin::NoRoot) && s.user == "root" {
        out.push_str(&format!(
            r#"# A non-root admin that logs in with the same key you use now.
id {u} >/dev/null 2>&1 || useradd -m -s /bin/bash {u}
usermod -aG sudo {u} 2>/dev/null || usermod -aG wheel {u}
install -d -m 700 -o {u} -g {u} /home/{u}/.ssh
cat /root/.ssh/authorized_keys >> /home/{u}/.ssh/authorized_keys
sort -u -o /home/{u}/.ssh/authorized_keys /home/{u}/.ssh/authorized_keys
chown {u}:{u} /home/{u}/.ssh/authorized_keys; chmod 600 /home/{u}/.ssh/authorized_keys
echo '{u} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-rackline-{u}
chmod 440 /etc/sudoers.d/90-rackline-{u}
visudo -cf /etc/sudoers.d/90-rackline-{u} >/dev/null
echo "/etc/sudoers.d/90-rackline-{u}" >> "$B/new-files"
"#,
            u = ADMIN_USER
        ));
    }

    if !sshd.is_empty() {
        let body = sshd.join("\n");
        if f.sshd_dropins {
            out.push_str(&format!(
                r#"# Settings in a drop-in that sorts before cloud-init's, so they win.
cat > /etc/ssh/sshd_config.d/10-rackline.conf <<CONF
# Written by Rackline. Undo: {undo}
{body}
CONF
"#,
                undo = "$B/undo.sh"
            ));
        } else {
            // No drop-in folder: comment out old values and append ours.
            for line in &sshd {
                for l in line.lines() {
                    let key = l.split_whitespace().next().unwrap_or_default();
                    out.push_str(&format!(
                        "sed -i -E 's/^[[:space:]]*({key})[[:space:]].*/# \\1 (set below by Rackline)/I' /etc/ssh/sshd_config\n"
                    ));
                }
            }
            out.push_str(&format!(
                "printf '\\n# Rackline\\n%b\\n' '{}' >> /etc/ssh/sshd_config\n",
                body.replace('\n', "\\n")
            ));
        }
        out.push_str(&format!("sshd -t\n{RELOAD}\n"));
    }

    if pins.contains(&Pin::Firewall) {
        out.push_str("command -v ufw >/dev/null 2>&1 || apt-get install -y -q ufw >/dev/null\n");
        out.push_str(
            "ufw default deny incoming >/dev/null\nufw default allow outgoing >/dev/null\n",
        );
        for p in allowed_ports(s, f) {
            out.push_str(&format!("ufw allow {p}/tcp >/dev/null\n"));
        }
        out.push_str("ufw --force enable >/dev/null\n");
    }
    if pins.contains(&Pin::Fail2ban) {
        out.push_str(&format!(
            r#"command -v fail2ban-server >/dev/null 2>&1 || apt-get install -y -q fail2ban >/dev/null
cat > /etc/fail2ban/jail.local <<'CONF'
# Written by Rackline.
[sshd]
enabled = true
port = {port}
maxretry = 5
findtime = 10m
bantime = 1h
CONF
systemctl enable --now fail2ban >/dev/null 2>&1
systemctl restart fail2ban
"#,
            port = s.port
        ));
    }
    if pins.contains(&Pin::AutoUpdates) {
        out.push_str(
            r#"dpkg -s unattended-upgrades >/dev/null 2>&1 || apt-get install -y -q unattended-upgrades >/dev/null
cat > /etc/apt/apt.conf.d/52rackline-unattended <<'CONF'
// Written by Rackline.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
CONF
systemctl enable --now unattended-upgrades >/dev/null 2>&1
"#,
        );
    }
    out.push_str("echo applied=1\n");
    out
}

/// Cancel the automatic undo once a fresh session got in.
pub fn keep_script(undo: &str) -> Option<String> {
    if let Some(unit) = undo.strip_prefix("systemd:") {
        return Some(format!(
            "systemctl stop {unit}.timer {unit}.service 2>/dev/null; echo kept=1"
        ));
    }
    undo.strip_prefix("file:")
        .map(|f| format!("touch '{f}'; echo kept=1"))
}

/// Run the undo now, from the saved backup folder.
pub fn undo_script(backup: &str) -> String {
    format!("sh '{backup}/undo.sh' && [ -f '{backup}/state' ] && echo undone=1")
}

/// Read `key=value` lines from a script's output.
pub fn value<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
}

/// A one-off fix from the Security list: what it runs and what it is for.
#[derive(Debug, Clone)]
pub struct OneOff {
    pub label: &'static str,
    pub title: String,
    pub script: String,
}

/// The fix offered for a finding that is not a pin, if any.
pub fn one_off(k: &Kind, f: &Facts) -> Option<OneOff> {
    match k {
        Kind::SecurityUpdates if f.apt => Some(OneOff {
            label: "Update",
            title: "Install security updates".into(),
            script: "export DEBIAN_FRONTEND=noninteractive\napt-get update -q >/dev/null\napt-get -y -q -o Dpkg::Options::=--force-confold upgrade\n[ -f /var/run/reboot-required ] && echo reboot=1\necho applied=1\n".into(),
        }),
        Kind::Cert => Some(OneOff {
            label: "Renew",
            title: "Renew TLS certificates".into(),
            script: "command -v certbot >/dev/null 2>&1 || { echo 'certbot is not installed' >&2; exit 3; }\ncertbot renew --non-interactive\nsystemctl reload nginx 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload caddy 2>/dev/null || true\necho applied=1\n".into(),
        }),
        Kind::FailedUnit(u) => {
            let unit: String = u
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "-_@.".contains(*c))
                .collect();
            Some(OneOff {
                label: "Restart",
                title: format!("Restart {unit}"),
                script: format!(
                    "systemctl restart {unit}\nsleep 2\nsystemctl is-active {unit}\necho applied=1\n"
                ),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rackline_core::OpenPort;

    fn fresh() -> (Server, Facts) {
        let mut s = Server::new("staging-old", "203.0.113.42");
        s.user = "root".into();
        let f = Facts {
            root_login: Some(true),
            password_auth: Some(true),
            firewall_active: Some(false),
            fail2ban_active: Some(false),
            auto_updates: Some(false),
            apt: true,
            sshd_dropins: true,
            open_ports: vec![
                OpenPort {
                    port: 22,
                    public: true,
                    process: None,
                },
                OpenPort {
                    port: 443,
                    public: true,
                    process: None,
                },
                OpenPort {
                    port: 3306,
                    public: true,
                    process: None,
                },
            ],
            ..Default::default()
        };
        (s, f)
    }

    #[test]
    fn every_pin_raises_the_score() {
        let (_, f) = fresh();
        for p in PINS {
            assert!(points(p, &f) > 0, "{p:?}");
        }
        let (now, after) = score_with(&f, &PINS);
        assert!(after > now);
        assert_eq!(after, 100);
    }

    #[test]
    fn script_backs_up_arms_undo_and_validates_before_reload() {
        let (s, f) = fresh();
        let sh = script(&PINS, &s, &f);
        let backup = sh.find("cp -a").unwrap();
        let arm = sh.find("systemd-run").unwrap();
        let change = sh.find("10-rackline.conf <<").unwrap();
        let check = sh.find("sshd -t").unwrap();
        let reload = check + sh[check..].find(RELOAD).unwrap();
        assert!(sh.contains(&format!("sshd -t\n{RELOAD}\n")));
        assert!(backup < arm && arm < change && change < check && check < reload);
        assert!(sh.starts_with("set -eu"));
        assert!(sh.contains("ufw allow 22/tcp") && sh.contains("ufw allow 443/tcp"));
        assert!(!sh.contains("ufw allow 3306"));
        assert!(sh.contains("useradd -m -s /bin/bash deploy"));
    }

    #[test]
    fn non_root_users_are_not_recreated_and_use_sudo() {
        let (mut s, f) = fresh();
        s.user = "anish".into();
        assert!(!script(&[Pin::NoRoot], &s, &f).contains("useradd"));
        assert!(as_root("true", "anish").ends_with("| sudo -n bash"));
        assert!(as_root("true", "root").ends_with("| bash"));
    }

    #[test]
    fn reads_values_back() {
        let out = "x\nbackup=/var/backups/rackline/1\nundo=systemd:rackline-undo-1\napplied=1\n";
        assert_eq!(value(out, "backup"), Some("/var/backups/rackline/1"));
        assert_eq!(
            keep_script(value(out, "undo").unwrap()).unwrap(),
            "systemctl stop rackline-undo-1.timer rackline-undo-1.service 2>/dev/null; echo kept=1"
        );
    }

    #[test]
    fn unit_names_are_sanitised() {
        let f = Facts::default();
        let fix = one_off(&Kind::FailedUnit("api; rm -rf /".into()), &f).unwrap();
        assert!(!fix.script.contains(';') || !fix.script.contains("rm"));
        assert!(fix.script.contains("systemctl restart apirm-rf"));
    }

    #[test]
    fn undo_runs_once_and_survives_systemd_without_pid1() {
        let (s, f) = fresh();
        let sh = script(&[Pin::KeysOnly], &s, &f);
        assert!(sh.contains("[ -f \"$B/state\" ] && exit 0"));
        assert!(sh.contains("command -v systemd-run >/dev/null 2>&1 && systemd-run"));
        assert!(undo_script("/b").contains("[ -f '/b/state' ]"));
    }
}
