//! The terminal's suggestion bar: read what is on screen, spot a known
//! failure, and suggest one command. Worked out on this computer, from the
//! text already in the terminal; nothing is sent anywhere. A suggestion is
//! typed into the prompt for you to read, never run for you.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hint {
    pub headline: String,
    pub cmd: String,
    pub note: &'static str,
}

fn tail(screen: &str, n: usize) -> Vec<&str> {
    let lines: Vec<&str> = screen.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

fn safe_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

/// A suggestion for the last screenful, if anything on it is a known failure.
/// `disk_pct` is root filesystem use when stats are in; `os` the probed OS.
pub fn suggest(screen: &str, disk_pct: Option<u8>, os: &str) -> Option<Hint> {
    let lines = tail(screen, 30);
    let text = lines.join("\n");
    let low = text.to_lowercase();
    let docker = low.contains("docker") || low.contains("compose");

    if low.contains("no space left on device") || low.contains("enospc") {
        let headline = match disk_pct {
            Some(p) => format!("Disk is {p}% full, that's what is failing."),
            None => "The disk is full, that's what is failing.".to_string(),
        };
        return Some(if docker {
            Hint {
                headline,
                cmd: "docker system df".into(),
                note: "shows what images, containers and volumes take, changes nothing",
            }
        } else {
            Hint {
                headline,
                cmd: "sudo du -xh --max-depth=2 / 2>/dev/null | sort -rh | head -15".into(),
                note: "finds what is big, changes nothing",
            }
        });
    }
    // systemd: "Failed to start nginx.service" or "nginx.service: Failed with result".
    for l in lines.iter().rev() {
        if let Some(i) = l.find(".service") {
            let start = l[..i]
                .rfind(|c: char| c.is_whitespace() || c == '(' || c == '\'')
                .map_or(0, |j| j + 1);
            let unit = &l[start..i];
            let failed = l.contains("Failed") || l.contains("failed") || l.contains("exited");
            if failed && safe_word(unit) {
                return Some(Hint {
                    headline: format!("{unit} failed to run."),
                    cmd: format!("sudo journalctl -u {unit} -n 50 --no-pager"),
                    note: "its last 50 log lines, changes nothing",
                });
            }
        }
    }
    if low.contains("address already in use") {
        return Some(Hint {
            headline: "Another process holds that port.".into(),
            cmd: "sudo ss -ltnp".into(),
            note: "lists what listens on which port, changes nothing",
        });
    }
    if docker && (low.contains("restarting (") || low.contains("exited with code")) {
        return Some(Hint {
            headline: "A container keeps exiting.".into(),
            cmd: "docker compose ps -a && docker compose logs --tail 40".into(),
            note: "status and recent logs, changes nothing",
        });
    }
    for l in lines.iter().rev().take(3) {
        // bash: "foo: command not found", zsh: "command not found: foo"
        let name = l
            .strip_suffix(": command not found")
            .and_then(|s| s.rsplit(": ").next())
            .or_else(|| l.split("command not found: ").nth(1));
        if let Some(name) = name.map(str::trim).filter(|n| safe_word(n)) {
            let os = os.to_lowercase();
            let cmd = if os.contains("ubuntu") || os.contains("debian") {
                format!("apt-cache policy {name}")
            } else if os.contains("fedora")
                || os.contains("rhel")
                || os.contains("rocky")
                || os.contains("alma")
            {
                format!("dnf provides {name}")
            } else {
                format!("command -v {name} || ls /usr/local/bin")
            };
            return Some(Hint {
                headline: format!("{name} is not installed here."),
                cmd,
                note: "checks where it would come from, changes nothing",
            });
        }
    }
    if low.contains("connection refused") {
        return Some(Hint {
            headline: "Nothing is listening where that connects.".into(),
            cmd: "sudo ss -ltnp".into(),
            note: "lists what listens on which port, changes nothing",
        });
    }
    match disk_pct {
        Some(p) if p >= 90 => Some(Hint {
            headline: format!("Disk is {p}% full."),
            cmd: "sudo du -xh --max-depth=2 / 2>/dev/null | sort -rh | head -15".into(),
            note: "finds what is big, changes nothing",
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::suggest;

    #[test]
    fn full_disk() {
        let s = "worker-1 | 08:42:11 ERROR ENOSPC: no space left on device\n$ docker compose logs";
        let h = suggest(s, Some(89), "Ubuntu").unwrap();
        assert_eq!(h.headline, "Disk is 89% full, that's what is failing.");
        assert_eq!(h.cmd, "docker system df");
    }

    #[test]
    fn failed_unit() {
        let s = "Job for nginx.service failed because the control process exited with error code.";
        assert_eq!(
            suggest(s, None, "").unwrap().cmd,
            "sudo journalctl -u nginx -n 50 --no-pager"
        );
        // Odd unit names are not put into a command.
        assert!(suggest("Failed to start $(x).service", None, "").is_none());
    }

    #[test]
    fn not_found() {
        let h = suggest(
            "deploy@box:~$ htop\nbash: htop: command not found",
            None,
            "Ubuntu 24.04",
        )
        .unwrap();
        assert_eq!(h.cmd, "apt-cache policy htop");
    }

    #[test]
    fn quiet_screen() {
        assert!(suggest("total 28\ndrwxr-x--- 5 probeuser", Some(40), "").is_none());
        assert!(suggest("", Some(95), "").is_some());
    }
}
