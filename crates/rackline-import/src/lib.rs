//! Import servers you already have, with no account and no copying of keys.
//!
//! * [`parse_ssh_config`] reads OpenSSH client config. It follows OpenSSH's
//!   "first value wins" rule, applies `Host *` defaults, and skips wildcard
//!   patterns and git forges (they are not servers you manage).
//! * [`parse_known_hosts`] lists host keys you have already trusted, so the
//!   first connection can be checked strictly instead of trust-on-first-use.

use rackline_core::Server;

/// One importable host, plus anything risky we noticed about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub server: Server,
    pub warnings: Vec<String>,
    /// Pre-selected in the import list. Git forges and similar are unticked.
    pub selected: bool,
}

const GIT_FORGES: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "ssh.dev.azure.com",
];

#[derive(Default, Clone)]
struct Block {
    patterns: Vec<String>,
    opts: Vec<(String, String)>,
}

fn split_kv(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // "Key value", "Key=value" and "Key = value" are all valid.
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = line[..idx].to_ascii_lowercase();
    let rest = line[idx..]
        .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
        .trim();
    let val = rest.trim_matches('"').to_string();
    Some((key, val))
}

fn is_pattern(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.starts_with('!')
}

fn glob(pat: &str, s: &str) -> bool {
    // Tiny glob for ssh Host patterns: '*' and '?'.
    fn go(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => go(&p[1..], s) || (!s.is_empty() && go(p, &s[1..])),
            (Some(b'?'), Some(_)) => go(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => go(&p[1..], &s[1..]),
            _ => false,
        }
    }
    go(pat.as_bytes(), s.as_bytes())
}

fn block_matches(b: &Block, alias: &str) -> bool {
    let mut hit = false;
    for p in &b.patterns {
        if let Some(neg) = p.strip_prefix('!') {
            if glob(neg, alias) {
                return false;
            }
        } else if glob(p, alias) {
            hit = true;
        }
    }
    hit
}

/// Parse an OpenSSH client config into import candidates, in file order.
/// `Include` and `Match` are not followed; their hosts are simply not listed.
pub fn parse_ssh_config(text: &str) -> Vec<Candidate> {
    let mut blocks: Vec<Block> = vec![Block {
        patterns: vec!["*".into()],
        opts: vec![],
    }];
    let mut in_match = false;
    for line in text.lines() {
        let Some((k, v)) = split_kv(line) else {
            continue;
        };
        match k.as_str() {
            "host" => {
                in_match = false;
                blocks.push(Block {
                    patterns: v.split_whitespace().map(str::to_string).collect(),
                    opts: vec![],
                });
            }
            "match" => in_match = true,
            _ if in_match => {}
            _ => blocks.last_mut().expect("root block").opts.push((k, v)),
        }
    }

    let aliases: Vec<String> = blocks
        .iter()
        .skip(1)
        .flat_map(|b| b.patterns.iter())
        .filter(|p| !is_pattern(p))
        .cloned()
        .fold(Vec::new(), |mut acc, a| {
            if !acc.contains(&a) {
                acc.push(a);
            }
            acc
        });

    aliases
        .into_iter()
        .map(|alias| resolve(&blocks, &alias))
        .collect()
}

fn resolve(blocks: &[Block], alias: &str) -> Candidate {
    // OpenSSH: for each option, the first obtained value wins, scanning blocks in order.
    let get = |key: &str| -> Option<String> {
        blocks
            .iter()
            .filter(|b| block_matches(b, alias))
            .flat_map(|b| b.opts.iter())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };

    let host = get("hostname").unwrap_or_else(|| alias.to_string());
    let mut s = Server::new(alias, host.clone());
    if let Some(p) = get("port").and_then(|p| p.parse().ok()) {
        s.port = p;
    }
    s.user = get("user").unwrap_or_else(|| "root".into());
    s.identity_file = get("identityfile");
    s.jump = get("proxyjump").filter(|j| !j.eq_ignore_ascii_case("none"));

    let mut warnings = Vec::new();
    if s.user == "root" {
        warnings.push("logs in as root".to_string());
    }
    if get("passwordauthentication").is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
        warnings.push("uses a password".to_string());
    }
    if get("stricthostkeychecking").is_some_and(|v| v.eq_ignore_ascii_case("no")) {
        warnings.push("host key checking is off".to_string());
    }
    let forge = GIT_FORGES.iter().any(|f| host.eq_ignore_ascii_case(f));
    Candidate {
        server: s,
        warnings,
        selected: !forge,
    }
}

/// A trusted host key line from `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHost {
    /// Plain host names, or the single raw `|1|salt|hash` field if hashed.
    pub hosts: Vec<String>,
    pub hashed: bool,
    pub key_type: String,
    pub key_b64: String,
    pub revoked: bool,
}

/// `ssh-ed25519` → `ed25519`, `sk-ssh-ed25519@openssh.com` → `ed25519-sk`.
pub fn short_kind(kind: &str) -> String {
    let k = kind.trim_end_matches("@openssh.com");
    if let Some(rest) = k.strip_prefix("sk-ssh-") {
        return format!("{rest}-sk");
    }
    if let Some(rest) = k.strip_prefix("sk-ecdsa-sha2-") {
        return format!("ecdsa-{rest}-sk");
    }
    k.trim_start_matches("ssh-")
        .trim_start_matches("ecdsa-sha2-")
        .to_string()
}

/// Parse `known_hosts`. Malformed lines are skipped, never guessed at.
pub fn parse_known_hosts(text: &str) -> Vec<KnownHost> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut parts = line.split_whitespace().peekable();
            let mut revoked = false;
            if let Some(m) = parts.peek().filter(|p| p.starts_with('@')) {
                revoked = *m == "@revoked";
                parts.next();
            }
            let hosts_field = parts.next()?;
            let key_type = parts.next()?.to_string();
            let key_b64 = parts.next()?.to_string();
            let hashed = hosts_field.starts_with("|1|");
            let hosts = if hashed {
                vec![hosts_field.to_string()]
            } else {
                hosts_field.split(',').map(str::to_string).collect()
            };
            Some(KnownHost {
                hosts,
                hashed,
                key_type,
                key_b64,
                revoked,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
# personal boxes
Host prod-api-01 prod-api-02
    HostName 49.12.0.10
    User deploy
    IdentityFile ~/.ssh/id_ed25519_sk

Host db-primary
  HostName=10.0.0.5
  User deploy
  ProxyJump prod-api-01

Host staging-old
    HostName 203.0.113.42
    PasswordAuthentication yes
    StrictHostKeyChecking no

Host github.com
    User git

Host *.internal
    User ops

Match host foo
    User nope

Host *
    User fallback
    Port 2222
    ServerAliveInterval 30
"#;

    fn by_name<'a>(c: &'a [Candidate], n: &str) -> &'a Candidate {
        c.iter().find(|x| x.server.name == n).unwrap()
    }

    #[test]
    fn lists_concrete_hosts_in_order_and_skips_patterns() {
        let c = parse_ssh_config(CONFIG);
        let names: Vec<_> = c.iter().map(|x| x.server.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "prod-api-01",
                "prod-api-02",
                "db-primary",
                "staging-old",
                "github.com"
            ]
        );
    }

    #[test]
    fn first_value_wins_and_star_fills_gaps() {
        let c = parse_ssh_config(CONFIG);
        let p = by_name(&c, "prod-api-02");
        assert_eq!(p.server.host, "49.12.0.10");
        assert_eq!(p.server.user, "deploy", "specific block beats Host *");
        assert_eq!(p.server.port, 2222, "Host * supplies the port");
        assert_eq!(
            p.server.identity_file.as_deref(),
            Some("~/.ssh/id_ed25519_sk")
        );
    }

    #[test]
    fn equals_syntax_and_jump_host() {
        let c = parse_ssh_config(CONFIG);
        let d = by_name(&c, "db-primary");
        assert_eq!(d.server.host, "10.0.0.5");
        assert_eq!(d.server.jump.as_deref(), Some("prod-api-01"));
    }

    #[test]
    fn flags_risky_hosts() {
        let c = parse_ssh_config(CONFIG);
        let s = by_name(&c, "staging-old");
        assert_eq!(s.server.user, "fallback");
        assert!(s.warnings.iter().any(|w| w.contains("password")));
        assert!(s.warnings.iter().any(|w| w.contains("host key")));
    }

    #[test]
    fn git_forges_are_unticked() {
        let c = parse_ssh_config(CONFIG);
        assert!(!by_name(&c, "github.com").selected);
        assert!(by_name(&c, "prod-api-01").selected);
    }

    #[test]
    fn match_blocks_are_ignored() {
        let c = parse_ssh_config(CONFIG);
        assert!(c.iter().all(|x| x.server.user != "nope"));
    }

    #[test]
    fn root_is_the_default_user_and_is_flagged() {
        let c = parse_ssh_config("Host box\n  HostName 1.2.3.4\n");
        assert_eq!(c[0].server.user, "root");
        assert_eq!(c[0].server.port, 22);
        assert!(c[0].warnings.iter().any(|w| w.contains("root")));
    }

    #[test]
    fn negated_patterns_exclude() {
        let c = parse_ssh_config("Host a b\nHost * !b\n  User x\n");
        assert_eq!(by_name(&c, "a").server.user, "x");
        assert_eq!(by_name(&c, "b").server.user, "root");
    }

    #[test]
    fn known_hosts_plain_hashed_and_revoked() {
        let kh = "\
49.12.0.10,prod-api-01 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA
|1|abc=|def= ecdsa-sha2-nistp256 AAAAE2VjZHNh
@revoked old.example.com ssh-rsa AAAAB3Nza
# comment
garbage
";
        let k = parse_known_hosts(kh);
        assert_eq!(k.len(), 3);
        assert_eq!(k[0].hosts, ["49.12.0.10", "prod-api-01"]);
        assert!(k[1].hashed && k[1].hosts == ["|1|abc=|def="]);
        assert!(k[2].revoked);
    }
    #[test]
    fn key_kinds_are_short() {
        assert_eq!(short_kind("ssh-ed25519"), "ed25519");
        assert_eq!(short_kind("sk-ssh-ed25519@openssh.com"), "ed25519-sk");
        assert_eq!(short_kind("ssh-rsa"), "rsa");
        assert_eq!(short_kind("ecdsa-sha2-nistp256"), "nistp256");
    }
}
