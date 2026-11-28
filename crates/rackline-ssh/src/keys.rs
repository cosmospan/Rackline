//! Who can log in: a read-only reader for `authorized_keys`, the login log
//! and open sessions, plus the revoke script.
//!
//! [`KEYS`] uses no sudo. As root it reads every account's keys; as anyone
//! else it reads that account's own file.

use russh::keys::{HashAlg, PublicKey};

/// Read-only. Prints `key=<account> <line>`, `used=<log line>` and
/// `open=<account>` lines for [`parse_keys`].
pub const KEYS: &str = r#"
if [ "$(id -u)" = 0 ]; then getent passwd | awk -F: '{print $1" "$6}'; else echo "$(id -un) $HOME"; fi |
while read -r u h; do
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -r "$f" ] && sed -e "s|^|key=$u |" "$f"
  done
done
{ journalctl -q -t sshd -t sshd-session -o short-iso --no-pager --since=-90d 2>/dev/null; cat /var/log/auth.log /var/log/secure 2>/dev/null; } | grep 'Accepted publickey' | tail -n 3000 | sed 's/^/used=/'
ps -eo args= 2>/dev/null | sed -n 's/^sshd[-a-z]*: \([^@ ]*\)@.*/open=\1/p'
true
"#;

/// One line of an `authorized_keys` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKey {
    pub account: String,
    /// `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ssh-rsa`, …
    pub kind: String,
    /// The base64 key blob, which is what identifies the line.
    pub blob: String,
    pub comment: String,
    /// The line starts with options such as `command="…"` or `from="…"`.
    pub restricted: bool,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    /// Modulus size for RSA keys.
    pub bits: Option<usize>,
}

impl AuthorizedKey {
    /// `ed25519`, `ed25519-sk`, `rsa-2048`, `ecdsa`.
    pub fn short_kind(&self) -> String {
        let k = self.kind.as_str();
        if k.starts_with("sk-ssh-ed25519") {
            "ed25519-sk".into()
        } else if k.starts_with("sk-ecdsa") {
            "ecdsa-sk".into()
        } else if k == "ssh-ed25519" {
            "ed25519".into()
        } else if k == "ssh-rsa" {
            self.bits.map_or("rsa".into(), |b| format!("rsa-{b}"))
        } else if k.starts_with("ecdsa") {
            "ecdsa".into()
        } else {
            k.trim_start_matches("ssh-").into()
        }
    }

    /// RSA under 3072 bits and DSA count as weak.
    pub fn weak(&self) -> bool {
        self.kind == "ssh-dss" || (self.kind == "ssh-rsa" && self.bits.is_none_or(|b| b < 3072))
    }
}

/// A successful key login from the server's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUse {
    /// `2026-10-29` (or `Oct 29` from an old-style syslog).
    pub when: String,
    pub account: String,
    pub from: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyReport {
    pub keys: Vec<AuthorizedKey>,
    /// Newest last.
    pub used: Vec<KeyUse>,
    /// Accounts with an open SSH session, one entry per session.
    pub open: Vec<String>,
}

impl KeyReport {
    /// The newest login with this key, on any account.
    pub fn last_use(&self, fingerprint: &str, account: &str) -> Option<&KeyUse> {
        self.used
            .iter()
            .rev()
            .find(|u| u.fingerprint == fingerprint && u.account == account)
    }
}

const KEY_TYPES: [&str; 4] = ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"];

/// The fingerprint and RSA size of a `type blob` pair.
pub fn fingerprint(kind: &str, blob: &str) -> Option<(String, Option<usize>)> {
    let key = PublicKey::from_openssh(&format!("{kind} {blob}")).ok()?;
    let bits = key.key_data().rsa().map(|r| r.key_size() as usize);
    Some((key.fingerprint(HashAlg::Sha256).to_string(), bits))
}

/// Parse one `authorized_keys` line (options, type, blob, comment).
pub fn parse_line(account: &str, line: &str) -> Option<AuthorizedKey> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Options can hold quoted spaces, so find the key type token instead of
    // splitting the options.
    let mut rest = line;
    let mut restricted = false;
    loop {
        let tok = rest.split_whitespace().next()?;
        if KEY_TYPES.iter().any(|t| tok.starts_with(t)) {
            break;
        }
        restricted = true;
        // Skip one options token, honouring double quotes.
        let mut quoted = false;
        let mut end = rest.len();
        for (i, ch) in rest.char_indices() {
            match ch {
                '"' => quoted = !quoted,
                c if c.is_whitespace() && !quoted && i > 0 => {
                    end = i;
                    break;
                }
                _ => {}
            }
        }
        rest = rest[end..].trim_start();
    }
    let mut it = rest.splitn(3, char::is_whitespace);
    let kind = it.next()?.to_string();
    let blob = it.next()?.to_string();
    let comment = it.next().unwrap_or("").trim().to_string();
    let (fingerprint, bits) = fingerprint(&kind, &blob)?;
    Some(AuthorizedKey {
        account: account.to_string(),
        kind,
        blob,
        comment,
        restricted,
        fingerprint,
        bits,
    })
}

fn parse_use(line: &str) -> Option<KeyUse> {
    let first = line.split_whitespace().next()?;
    let when = if first.len() >= 10 && first.as_bytes()[4] == b'-' {
        first[..10].to_string()
    } else {
        // `Oct 29 12:00:00 host sshd…`
        line.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let after = |word: &str| {
        let i = line.find(word)? + word.len();
        line[i..].split_whitespace().next().map(str::to_string)
    };
    let fingerprint = line
        .split_whitespace()
        .find(|t| t.starts_with("SHA256:"))?
        .to_string();
    Some(KeyUse {
        when,
        account: after(" for ")?,
        from: after(" from ")?,
        fingerprint,
    })
}

/// Parse the output of [`KEYS`].
pub fn parse_keys(out: &str) -> KeyReport {
    let mut r = KeyReport::default();
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("key=") {
            if let Some((account, l)) = rest.split_once(' ') {
                if let Some(k) = parse_line(account, l) {
                    if !r
                        .keys
                        .iter()
                        .any(|o| o.account == k.account && o.blob == k.blob)
                    {
                        r.keys.push(k);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("used=") {
            if let Some(u) = parse_use(rest) {
                r.used.push(u);
            }
        } else if let Some(a) = line.strip_prefix("open=") {
            r.open.push(a.to_string());
        }
    }
    r
}

/// Account names and key blobs go into a shell script, so only plain
/// characters are allowed.
fn safe_account(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 32
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn safe_blob(b: &str) -> bool {
    b.len() >= 16
        && b.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

/// Remove the key `blob` from `account`'s `authorized_keys`.
///
/// It keeps a dated backup next to the file (old backups go after 30 days)
/// and rewrites the file in place so owner and mode stay. When `keep` is not
/// empty, at least one of those blobs must still be in the file afterwards,
/// so you cannot cut off your own access. Prints `backup=` and `removed=`.
pub fn revoke_script(account: &str, blob: &str, keep: &[String]) -> Option<String> {
    if !safe_account(account) || !safe_blob(blob) || !keep.iter().all(|k| safe_blob(k)) {
        return None;
    }
    let mut s = format!(
        r#"set -eu
H=$(getent passwd '{account}' | cut -d: -f6)
F="$H/.ssh/authorized_keys"
[ -f "$F" ] || {{ echo "no authorized_keys for {account}" >&2; exit 3; }}
# Time plus this shell's pid: two runs in the same second never share a name.
B="$F.rackline-$(date +%Y%m%d-%H%M%S)-$$.bak"
[ -e "$B" ] && {{ echo "backup $B already exists" >&2; exit 5; }}
cp -p "$F" "$B"
grep -vF '{blob}' "$B" > "$F.rackline-new" || true
"#
    );
    if !keep.is_empty() {
        let any = keep
            .iter()
            .map(|k| format!("grep -qF '{k}' \"$F.rackline-new\""))
            .collect::<Vec<_>>()
            .join(" || ");
        s.push_str(&format!(
            "{any} || {{ rm -f \"$F.rackline-new\" \"$B\"; echo 'none of your keys would be left' >&2; exit 4; }}\n"
        ));
    }
    s.push_str(
        r#"cat "$F.rackline-new" > "$F"
rm -f "$F.rackline-new"
find "$H/.ssh" -maxdepth 1 -name 'authorized_keys.rackline-*.bak' -mtime +30 -delete 2>/dev/null || true
echo "backup=$B"
echo "removed=$(( $(wc -l < "$B") - $(wc -l < "$F") ))"
"#,
    );
    Some(s)
}

/// Put `authorized_keys` back from a backup made by [`revoke_script`].
pub fn restore_script(backup: &str) -> Option<String> {
    let ok = backup.ends_with(".bak")
        && backup.contains("/.ssh/authorized_keys.rackline-")
        && !backup.contains('\'')
        && !backup.contains("..");
    ok.then(|| {
        let f = backup.split(".rackline-").next().unwrap_or_default();
        format!("cat '{backup}' > '{f}' && echo restored=1")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn parses_plain_and_restricted_lines() {
        let k = parse_line("deploy", &format!("ssh-ed25519 {ED} anish@mbp")).unwrap();
        assert_eq!(k.comment, "anish@mbp");
        assert!(!k.restricted);
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert_eq!(k.short_kind(), "ed25519");
        let r = parse_line(
            "deploy",
            &format!(r#"command="echo hi there",no-pty ssh-ed25519 {ED} github-actions"#),
        )
        .unwrap();
        assert!(r.restricted);
        assert_eq!(r.comment, "github-actions");
        assert_eq!(r.fingerprint, k.fingerprint);
        assert!(parse_line("x", "# a comment").is_none());
        assert!(parse_line("x", "ssh-ed25519 notbase64").is_none());
    }

    #[test]
    fn parses_report_and_logins() {
        let out = format!(
            "key=root ssh-ed25519 {ED} me\nkey=root ssh-ed25519 {ED} me\n\
             used=2026-10-29T12:00:00+0000 h sshd[1]: Accepted publickey for root from 81.2.3.4 port 5 ssh2: ED25519 SHA256:abc\n\
             used=Oct 30 09:00:00 h sshd[2]: Accepted publickey for deploy from 10.0.0.9 port 6 ssh2: RSA SHA256:def\n\
             open=root\n"
        );
        let r = parse_keys(&out);
        assert_eq!(r.keys.len(), 1, "duplicate lines collapse");
        assert_eq!(r.used[0].when, "2026-10-29");
        assert_eq!(r.used[0].from, "81.2.3.4");
        assert_eq!(r.used[1].when, "Oct 30");
        assert_eq!(r.used[1].account, "deploy");
        assert_eq!(r.last_use("SHA256:def", "deploy").unwrap().from, "10.0.0.9");
        assert_eq!(r.open, ["root"]);
    }

    #[test]
    fn keys_script_is_read_only() {
        for bad in ["sudo", " rm ", "> ", ">>", "tee", "chmod", "sed -i"] {
            assert!(!KEYS.contains(bad), "KEYS must not contain {bad:?}");
        }
    }

    #[test]
    fn revoke_refuses_odd_input_and_keeps_your_key() {
        assert!(revoke_script("root; rm -rf /", ED, &[]).is_none());
        assert!(revoke_script("root", "AAAA'; rm -rf / #", &[]).is_none());
        let s = revoke_script("deploy", ED, &["AAAAB3NzaC1yc2EAAAADAQAB".into()]).unwrap();
        let backup = s.find("cp -p").unwrap();
        let guard = s.find("none of your keys would be left").unwrap();
        let write = s.find("cat \"$F.rackline-new\" > \"$F\"").unwrap();
        assert!(backup < guard && guard < write);
        assert!(
            restore_script("/home/deploy/.ssh/authorized_keys.rackline-20261128-1.bak").is_some()
        );
        assert!(restore_script("/etc/shadow").is_none());
    }
}
