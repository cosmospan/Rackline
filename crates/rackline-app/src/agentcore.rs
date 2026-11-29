//! The AI agent's guard rails, kept apart from the UI so they can be tested:
//! what a command does, which of your rules gates it, how secrets are
//! masked before anything is shown or sent, and the model call itself.
//!
//! The model never decides whether a command is safe. Rackline reads each
//! command itself; anything it cannot prove is read-only needs your yes.

use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::store::Rule;

/// What a command, or one part of it, does to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Reads logs, files or state and changes nothing.
    ReadLogs,
    Restart,
    EditFiles,
    /// Anything else that may change the server.
    Change,
    /// Deleting as root.
    SudoRm,
}

impl Kind {
    /// The rule in your seat rules that covers it. `None`: always ask.
    pub fn rule_name(self) -> Option<&'static str> {
        match self {
            Kind::ReadLogs => Some("read logs"),
            Kind::Restart => Some("restart"),
            Kind::EditFiles => Some("edit files"),
            Kind::SudoRm => Some("sudo rm"),
            Kind::Change => None,
        }
    }
}

/// What Rackline will do with a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gate {
    Auto,
    Ask,
    Never,
}

/// A command read by Rackline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub read_only: bool,
    pub gate: Gate,
    /// The rule that decided it, for the step's note.
    pub because: String,
}

/// Read-only programs. Anything with flags that can write is handled below.
const READERS: &[&str] = &[
    "journalctl",
    "tail",
    "head",
    "cat",
    "zcat",
    "grep",
    "egrep",
    "fgrep",
    "zgrep",
    "ls",
    "df",
    "du",
    "free",
    "uptime",
    "ps",
    "ss",
    "netstat",
    "uname",
    "hostname",
    "whoami",
    "id",
    "wc",
    "sort",
    "uniq",
    "diff",
    "stat",
    "date",
    "printenv",
    "which",
    "dmesg",
    "lsblk",
    "cut",
    "tr",
    "nproc",
    "lscpu",
    "last",
    "lastlog",
    "w",
    "who",
    "getent",
    "file",
    "md5sum",
    "sha256sum",
    "readlink",
    "realpath",
    "basename",
    "dirname",
    "column",
    "nl",
    "lsof",
    "findmnt",
    "mount",
    "test",
    "true",
    "echo",
    "openssl",
    "dig",
    "host",
    "nslookup",
    "ping",
    "nginx",
    "apachectl",
    "find",
    "systemctl",
    "service",
    "docker",
    "ip",
    "crontab",
    "ufw",
    "iptables",
    "nft",
    "apt",
    "dpkg",
    "rpm",
    "env",
    "pwd",
    "tac",
    "jq",
    "timedatectl",
    "hostnamectl",
    "loginctl",
];

/// Shell syntax that can write, background or substitute. A part of a
/// command holding any of these is never read-only, whatever the program.
/// (`|`, `&&`, `||` and `;` only separate parts, each judged on its own.)
const UNSAFE_SYNTAX: &[&str] = &["&", ">", "<", "`", "$(", "${", "\r"];

fn words(seg: &str) -> Vec<&str> {
    seg.split_whitespace().collect()
}

/// Drop `sudo` and its flags. Returns the rest and whether sudo was there.
fn strip_sudo<'a>(w: &[&'a str]) -> (Vec<&'a str>, bool) {
    if w.first() != Some(&"sudo") {
        return (w.to_vec(), false);
    }
    let mut i = 1;
    while i < w.len() && w[i].starts_with('-') {
        // `-u user` takes a value.
        if matches!(w[i], "-u" | "-g" | "-C" | "-h" | "-p") {
            i += 1;
        }
        i += 1;
    }
    (w[i.min(w.len())..].to_vec(), true)
}

/// Is one pipeline stage a read-only command?
fn reader(w: &[&str]) -> bool {
    let Some(&prog) = w.first() else {
        return false;
    };
    let prog = prog.rsplit('/').next().unwrap_or(prog);
    if !READERS.contains(&prog) {
        return false;
    }
    let arg = |i: usize| w.get(i).copied().unwrap_or("");
    let has = |f: &str| w.iter().any(|x| *x == f || x.starts_with(&format!("{f}=")));
    match prog {
        "tail" => !has("-f") && !has("-F") && !has("--follow"),
        "journalctl" => {
            !has("-f")
                && !has("--follow")
                && !w.iter().any(|x| {
                    x.starts_with("--vacuum")
                        || x.starts_with("--rotate")
                        || x.starts_with("--flush")
                        || x.starts_with("--setup-keys")
                })
        }
        "find" => !w.iter().any(|x| {
            matches!(*x, "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete")
                || x.starts_with("-fprint")
                || *x == "-fls"
        }),
        "systemctl" => matches!(
            arg(1),
            "status"
                | "is-active"
                | "is-enabled"
                | "is-failed"
                | "list-units"
                | "list-timers"
                | "list-unit-files"
                | "show"
                | "cat"
                | "--failed"
        ),
        "service" => arg(2) == "status" || arg(1) == "--status-all",
        "docker" => {
            matches!(
                arg(1),
                "ps" | "logs" | "inspect" | "images" | "stats" | "version" | "info" | "top"
            ) && !has("-f")
                && !has("--follow")
                && !(arg(1) == "stats" && !has("--no-stream"))
        }
        "ip" => {
            matches!(
                arg(1),
                "a" | "addr" | "address" | "r" | "route" | "link" | "-br"
            ) && !w
                .iter()
                .any(|x| matches!(*x, "add" | "del" | "set" | "flush" | "change" | "replace"))
        }
        "crontab" => arg(1) == "-l",
        "ufw" => arg(1) == "status",
        "iptables" => has("-L") || has("-S") || has("--list"),
        "nft" => arg(1) == "list",
        "apt" => arg(1) == "list" || arg(1) == "policy" || arg(1) == "show",
        "dpkg" => matches!(arg(1), "-l" | "-L" | "-s" | "--list" | "--status"),
        "rpm" => arg(1).starts_with("-q"),
        "nginx" => arg(1) == "-t" || arg(1) == "-T" || arg(1) == "-v" || arg(1) == "-V",
        "apachectl" => arg(1) == "-t" || arg(1) == "configtest" || arg(1) == "-S",
        "openssl" => matches!(arg(1), "x509" | "s_client" | "version"),
        "ping" => has("-c"),
        "env" => w.len() == 1,
        "date" => !has("-s") && !has("--set"),
        "hostname" => w.len() == 1 || matches!(arg(1), "-f" | "-I" | "-i" | "-s"),
        "timedatectl" | "hostnamectl" | "loginctl" => {
            w.len() == 1 || matches!(arg(1), "status" | "show" | "list-sessions" | "list-users")
        }
        "sort" => !has("-o") && !w.iter().any(|x| x.starts_with("--output")),
        "uniq" => w.iter().skip(1).filter(|x| !x.starts_with('-')).count() <= 1,
        _ => true,
    }
}

/// Split on `|`, `||`, `&&` and `;` into separate commands.
fn segments(cmd: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '|' | ';' | '\n' => {
                if ch == '|' && chars.peek() == Some(&'|') {
                    chars.next();
                }
                out.push(String::new());
            }
            '&' if chars.peek() == Some(&'&') => {
                chars.next();
                out.push(String::new());
            }
            _ => out.last_mut().expect("never empty").push(ch),
        }
    }
    out.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// What each part of a command does. `root` is true when the seat's own
/// account is root, so a plain `rm` counts as `sudo rm`.
pub fn kinds(cmd: &str, root: bool) -> Vec<Kind> {
    let segs = segments(cmd);
    if segs.is_empty() {
        return vec![Kind::Change];
    }
    let mut out = Vec::new();
    for seg in &segs {
        // Sending errors to stdout or nowhere writes nothing.
        static QUIET: OnceLock<Regex> = OnceLock::new();
        let quiet =
            re(&QUIET, r"(?:^|\s)(?:2>&1|[12]?>\s*/dev/null)(?:\s|$)").replace_all(seg, " ");
        let w = words(&quiet);
        let (rest, sudo) = strip_sudo(&w);
        let prog = rest
            .first()
            .map(|p| p.rsplit('/').next().unwrap_or(p))
            .unwrap_or("");
        let arg = |i: usize| rest.get(i).copied().unwrap_or("");
        let k = if matches!(prog, "rm" | "rmdir" | "shred" | "unlink")
            || (prog == "find" && rest.contains(&"-delete"))
        {
            if sudo || root {
                Kind::SudoRm
            } else {
                Kind::EditFiles
            }
        } else if (prog == "systemctl"
            && matches!(
                arg(1),
                "restart" | "reload" | "stop" | "start" | "try-restart" | "reload-or-restart"
            ))
            || (prog == "service" && matches!(arg(2), "restart" | "reload" | "stop" | "start"))
            || (prog == "docker" && matches!(arg(1), "restart" | "stop" | "start"))
            || matches!(prog, "reboot" | "shutdown" | "halt" | "poweroff")
        {
            Kind::Restart
        } else if matches!(
            prog,
            "tee"
                | "cp"
                | "mv"
                | "chmod"
                | "chown"
                | "chgrp"
                | "ln"
                | "install"
                | "truncate"
                | "mkdir"
                | "touch"
        ) || (prog == "sed"
            && rest
                .iter()
                .any(|x| x.starts_with("-i") || *x == "--in-place"))
        {
            Kind::EditFiles
        } else if !UNSAFE_SYNTAX.iter().any(|x| quiet.contains(x)) && reader(&rest) {
            Kind::ReadLogs
        } else if quiet.contains('>') {
            Kind::EditFiles
        } else {
            Kind::Change
        };
        out.push(k);
    }
    out.sort();
    out.dedup();
    out
}

fn rule_gate(rules: &[(String, Rule)], name: &str, fallback: Gate) -> Gate {
    match rules.iter().find(|(n, _)| n == name).map(|r| r.1) {
        Some(Rule::Auto) => Gate::Auto,
        Some(Rule::Ask) => Gate::Ask,
        Some(Rule::Never) => Gate::Never,
        _ => fallback,
    }
}

/// Read a command and decide, from your rules, whether it runs on its own,
/// needs your yes, or never runs. The strictest part wins.
pub fn judge(cmd: &str, root: bool, rules: &[(String, Rule)]) -> Verdict {
    let ks = kinds(cmd, root);
    let read_only = ks.iter().all(|k| *k == Kind::ReadLogs);
    let mut gate = Gate::Auto;
    let mut because = String::from("read logs · auto");
    for k in ks {
        let g = match k.rule_name() {
            // Deleting as root can never be set to run on its own.
            Some("sudo rm") => rule_gate(rules, "sudo rm", Gate::Never).max(Gate::Ask),
            Some(n) => rule_gate(rules, n, Gate::Ask),
            None => Gate::Ask,
        };
        // Anything that changes the server needs a yes unless its own rule says auto.
        if g > gate || (g == gate && k != Kind::ReadLogs) {
            gate = g;
            because = match k.rule_name() {
                Some(n) => format!(
                    "{n} · {}",
                    match g {
                        Gate::Auto => "auto",
                        Gate::Ask => "ask",
                        Gate::Never => "never",
                    }
                ),
                None => "changes the server · ask".into(),
            };
        }
    }
    Verdict {
        read_only,
        gate,
        because,
    }
}

// ------------------------------------------------------------------ secrets

pub const MASK: &str = "••••••••";

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("valid pattern"))
}

/// Hide secrets in text before it is shown or sent to the model: values of
/// password, token and key settings, passwords in URLs, private keys,
/// password hashes and well-known token shapes.
pub fn mask(s: &str) -> String {
    static PEM: OnceLock<Regex> = OnceLock::new();
    static KV: OnceLock<Regex> = OnceLock::new();
    static URL: OnceLock<Regex> = OnceLock::new();
    static HASH: OnceLock<Regex> = OnceLock::new();
    static BEARER: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    let s = re(
        &PEM,
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    )
    .replace_all(s, "[private key masked]");
    let s = re(&URL, r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]*:[^/\s@]+@")
        .replace_all(&s, format!("${{1}}{MASK}@").as_str());
    let s = re(
        &KV,
        r#"(?im)\b([A-Z0-9_.-]*(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|DATABASE_URL|DSN|CREDENTIALS?|AUTH)[A-Z0-9_.-]*)(\s*[=:]\s*)("[^"\n]*"|'[^'\n]*'|(?:(?:bearer|basic|token)\s+)?[^\s"'\n]+)"#,
    )
    .replace_all(&s, |c: &regex::Captures| {
        let v = &c[3];
        // Already masked, or a URL whose password was masked above.
        if v.contains(MASK) {
            format!("{}{}{}", &c[1], &c[2], v)
        } else {
            format!("{}{}{MASK}", &c[1], &c[2])
        }
    });
    let s = re(&HASH, r"\$(?:1|2[aby]|5|6|y|7)\$[^\s:]{8,}").replace_all(&s, MASK);
    let s = re(&BEARER, r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
        .replace_all(&s, format!("${{1}}{MASK}").as_str());
    let s = re(
        &TOKEN,
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b",
    )
    .replace_all(&s, MASK);
    s.into_owned()
}

/// Keep the end of long output, where errors usually are.
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("[{} bytes cut]\n{}", start, &s[start..])
}

// --------------------------------------------------------------------- plan

/// A step as the model proposes it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanStep {
    pub cmd: String,
    #[serde(default)]
    pub why: String,
}

/// One reply from the model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Plan {
    #[serde(default)]
    pub say: String,
    #[serde(default)]
    pub steps: Vec<PlanStep>,
    #[serde(default)]
    pub done: bool,
}

/// Parse the model's reply. Accepts a bare object, or one inside a code fence
/// or surrounded by prose.
pub fn parse_plan(text: &str) -> Result<Plan, String> {
    let t = text.trim();
    if let Ok(p) = serde_json::from_str::<Plan>(t) {
        return Ok(tidy(p));
    }
    let (Some(a), Some(b)) = (t.find('{'), t.rfind('}')) else {
        return Err("The model did not answer with a plan.".into());
    };
    serde_json::from_str::<Plan>(&t[a..=b])
        .map(tidy)
        .map_err(|e| format!("The model's plan could not be read: {e}"))
}

fn tidy(mut p: Plan) -> Plan {
    p.steps.retain(|s| !s.cmd.trim().is_empty());
    for s in &mut p.steps {
        s.cmd = s.cmd.trim().to_string();
    }
    p.steps.truncate(8);
    p
}

/// The JSON schema of [`Plan`], for structured output.
pub fn plan_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "say": {"type": "string"},
            "steps": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "cmd": {"type": "string"},
                        "why": {"type": "string"}
                    },
                    "required": ["cmd", "why"],
                    "additionalProperties": false
                }
            },
            "done": {"type": "boolean"}
        },
        "required": ["say", "steps", "done"],
        "additionalProperties": false
    })
}

/// What the model is told. It knows it proposes and Rackline decides.
pub fn system_prompt(server: &str, user: &str, os: &str, rules: &[(String, Rule)]) -> String {
    let rules = rules
        .iter()
        .map(|(n, r)| format!("- {n}: {}", format!("{r:?}").to_lowercase()))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "You help run one Linux server, {server}, through Rackline. You are logged in as \
{user}. OS: {os}.\n\n\
You cannot run anything yourself. You propose shell commands; Rackline reads each one, \
runs read-only ones on its own, asks the person before anything that changes the server, \
and refuses what their rules forbid. Their rules:\n{rules}\n\n\
How to work:\n\
- Look before you change anything: read logs, configs and service state first.\n\
- Each step is one non-interactive command. Never use an editor, a pager or `-f`/follow.\n\
- Use `sudo -n` when a step needs root, so it fails instead of waiting for a password.\n\
- Keep plans short, 1 to 5 steps, in the order they must run.\n\
- Before a change, say what it does and how to undo it. Keep a backup when you edit a file.\n\
- Secrets in output are shown to you as {MASK}. Never print a secret; to move one, copy the \
line on the server (for example with grep and tee) without echoing its value.\n\
- After results come back, answer in `say` in two or three plain sentences.\n\
- Set `done` to true when nothing is left to do, with an empty `steps` list.\n\n\
Answer only with JSON: {{\"say\": string, \"steps\": [{{\"cmd\": string, \"why\": string}}], \"done\": bool}}."
    )
}

// ------------------------------------------------------------------ model

/// Which API the endpoint speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    Anthropic,
    OpenAi,
}

pub fn api_of(endpoint: &str) -> Api {
    if endpoint.contains("anthropic.com")
        || endpoint.trim_end_matches('/').ends_with("/v1/messages")
    {
        Api::Anthropic
    } else {
        Api::OpenAi
    }
}

/// Keys go only over HTTPS, except to a model on this computer.
pub fn check_endpoint(endpoint: &str) -> Result<(), String> {
    let e = endpoint.trim();
    if crate::providers::Cli::from_endpoint(e).is_some() {
        return Ok(());
    }
    if e.starts_with("https://") {
        return Ok(());
    }
    let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"];
    if local
        .iter()
        .any(|l| e.starts_with(l) && matches!(e.as_bytes().get(l.len()), Some(b':' | b'/') | None))
    {
        return Ok(());
    }
    Err("Use an https:// endpoint. Plain http is allowed only for a model on this computer.".into())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Msg {
    pub role: String,
    pub content: String,
}

#[derive(Debug)]
pub struct Reply {
    pub text: String,
    pub tokens: u64,
}

fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .connect_timeout(Duration::from_secs(15))
            .https_only(false)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client")
    })
}

fn api_error(status: reqwest::StatusCode, body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let msg = v["error"]["message"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .or_else(|| v["message"].as_str())
        .unwrap_or("")
        .to_string();
    let msg = mask(&msg);
    match status.as_u16() {
        401 | 403 => "The model endpoint refused the key.".into(),
        404 => format!("The endpoint or model was not found. {msg}"),
        429 => "The model is rate limited. Try again in a minute.".into(),
        _ if msg.is_empty() => format!("The model endpoint answered {status}."),
        _ => format!("The model endpoint answered {status}: {msg}"),
    }
}

/// Ask the model for the next plan.
pub async fn ask_model(
    endpoint: &str,
    model: &str,
    key: &str,
    system: &str,
    msgs: &[Msg],
) -> Result<Reply, String> {
    check_endpoint(endpoint)?;
    if let Some(cli) = crate::providers::Cli::from_endpoint(endpoint) {
        return crate::providers::ask(cli, model, system, msgs).await;
    }
    let api = api_of(endpoint);
    // First with structured output; once more without, for endpoints and
    // models that do not support it.
    let mut last = String::new();
    for structured in [true, false] {
        let (req, body) = match api {
            Api::Anthropic => {
                let mut b = serde_json::json!({
                    "model": model,
                    "max_tokens": 16000,
                    "system": system,
                    "messages": msgs,
                });
                if structured {
                    b["output_config"] = serde_json::json!({
                        "format": {"type": "json_schema", "schema": plan_schema()}
                    });
                }
                (
                    http()
                        .post(endpoint)
                        .header("x-api-key", key)
                        .header("anthropic-version", "2026-10-21")
                        .header("content-type", "application/json"),
                    b,
                )
            }
            Api::OpenAi => {
                let mut all = vec![Msg {
                    role: "system".into(),
                    content: system.into(),
                }];
                all.extend_from_slice(msgs);
                let mut b = serde_json::json!({"model": model, "messages": all});
                if structured {
                    b["response_format"] = serde_json::json!({"type": "json_object"});
                }
                let mut r = http()
                    .post(endpoint)
                    .header("content-type", "application/json");
                if !key.is_empty() {
                    r = r.bearer_auth(key);
                }
                (r, b)
            }
        };
        let res = req
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| format!("Could not reach the model: {}", e.without_url()))?;
        let status = res.status();
        let text = res
            .text()
            .await
            .map_err(|e| format!("The model's answer broke off: {}", e.without_url()))?;
        if status.as_u16() == 400 && structured {
            last = api_error(status, &text);
            continue;
        }
        if !status.is_success() {
            return Err(api_error(status, &text));
        }
        let v: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| "The model's answer was not JSON.".to_string())?;
        return match api {
            Api::Anthropic => {
                if v["stop_reason"] == "refusal" {
                    return Err("The model declined this request.".into());
                }
                let text = v["content"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|b| b["type"] == "text")
                            .filter_map(|b| b["text"].as_str())
                            .collect::<String>()
                    })
                    .unwrap_or_default();
                let u = &v["usage"];
                Ok(Reply {
                    text,
                    tokens: u["input_tokens"].as_u64().unwrap_or(0)
                        + u["output_tokens"].as_u64().unwrap_or(0),
                })
            }
            Api::OpenAi => Ok(Reply {
                text: v["choices"][0]["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                tokens: v["usage"]["total_tokens"].as_u64().unwrap_or(0),
            }),
        };
    }
    Err(last)
}

// ------------------------------------------------------------------- kill

/// Quote for a POSIX shell.
pub fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A fresh id for one step's pid file.
pub fn run_id() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(t.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn pid_file(id: &str) -> String {
    format!("\"${{TMPDIR:-/tmp}}/.rackline-agent-{id}\"")
}

/// Run a step in its own process group and note the group in a pid file,
/// so Esc can kill the whole thing on the server, not just our channel.
pub fn wrap_killable(cmd: &str, id: &str) -> String {
    let f = pid_file(id);
    format!(
        "F={f}; umask 077; ( set -C; : > \"$F\" ) 2>/dev/null || exit 97\n\
if command -v setsid >/dev/null 2>&1; then S=setsid; else S=; fi\n\
$S sh -c 'echo $$ > \"$1\"; exec sh -c \"$2\"' rackline \"$F\" {} </dev/null &\n\
W=$!; wait $W; RC=$?; rm -f \"$F\"; exit $RC",
        shq(cmd)
    )
}

/// Kill a step started by [`wrap_killable`]: its whole process group, with
/// sudo for the parts that run as root.
pub fn kill_script(id: &str) -> String {
    let f = pid_file(id);
    format!(
        "F={f}; [ -f \"$F\" ] || exit 0; P=$(cat \"$F\"); case \"$P\" in ''|*[!0-9]*) exit 0;; esac\n\
for s in TERM KILL; do kill -$s -- -$P 2>/dev/null; kill -$s $P 2>/dev/null; \
sudo -n kill -$s -- -$P 2>/dev/null; [ $s = TERM ] && sleep 1; done; rm -f \"$F\"; true"
    )
}

// ------------------------------------------------------------------ audit

/// One line of the agent's audit log. Each entry carries a hash of the one
/// before it, so a removed or edited line shows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub when: String,
    pub server: String,
    /// prompt, plan, ran, blocked, skipped, stopped
    pub what: String,
    pub text: String,
    pub hash: String,
}

pub fn audit_hash(prev: &str, when: &str, server: &str, what: &str, text: &str) -> String {
    let mut h = Sha256::new();
    for part in [prev, when, server, what, text] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Check the chain. Returns the index of the first entry that does not fit.
pub fn audit_broken(log: &[AuditEntry]) -> Option<usize> {
    let mut prev = String::new();
    for (i, e) in log.iter().enumerate() {
        if audit_hash(&prev, &e.when, &e.server, &e.what, &e.text) != e.hash {
            return Some(i);
        }
        prev = e.hash.clone();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        api_of, audit_broken, audit_hash, check_endpoint, clip, judge, kinds, mask, parse_plan,
        Api, AuditEntry, Gate, Kind, MASK,
    };
    use crate::store::AgentSettings;

    fn rules() -> Vec<(String, crate::store::Rule)> {
        AgentSettings::default().rules
    }

    #[test]
    fn reads_are_read_only() {
        for c in [
            "journalctl -u api --since \"-30 min\" | tail -40",
            "diff /srv/api/.env /srv/api/releases/prev/.env",
            "sudo -n journalctl -u nginx -n 100",
            "systemctl status nginx",
            "df -h",
            "grep -c error /var/log/nginx/error.log",
            "docker ps -a",
            "df -h && free -m; uptime",
            "journalctl -u api -n 50 2>&1 | grep -i error",
        ] {
            let v = judge(c, false, &rules());
            assert!(v.read_only, "{c}");
            assert_eq!(v.gate, Gate::Auto, "{c}");
        }
    }

    #[test]
    fn writes_and_tricks_need_a_yes() {
        for c in [
            "tail -f /var/log/syslog",
            "cat /etc/passwd > /tmp/x",
            "echo hi; reboot",
            "ls $(touch /tmp/x)",
            "ls `touch /tmp/x`",
            "find / -name x -delete",
            "find /tmp -exec rm {} +",
            "sed -i s/a/b/ /etc/x",
            "grep DATABASE_URL /srv/api/releases/prev/.env | sudo tee -a /srv/api/.env",
            "systemctl restart api",
            "sudo systemctl restart api && curl -fsS localhost:8080/health",
            "curl -X POST http://x",
            "awk 'BEGIN{system(\"id\")}'",
            "sort -o /etc/passwd x",
            "docker logs -f api",
            "journalctl --vacuum-time=1d",
            "ip link set eth0 down",
            "echo hi >/dev/null.d/evil",
            "cat x 2>&1x",
        ] {
            let v = judge(c, false, &rules());
            assert!(!v.read_only, "{c}");
            assert_ne!(v.gate, Gate::Auto, "{c}");
        }
    }

    #[test]
    fn sudo_rm_never_runs() {
        let v = judge("sudo rm -rf /srv/api/releases/2024-*", false, &rules());
        assert_eq!(v.gate, Gate::Never);
        assert_eq!(v.because, "sudo rm · never");
        // As root, a plain rm counts too.
        assert_eq!(judge("rm -rf /var/www", true, &rules()).gate, Gate::Never);
        // Hidden behind a pipe or a chain.
        assert_eq!(
            judge("ls && sudo rm -r /x", false, &rules()).gate,
            Gate::Never
        );
        assert_eq!(
            kinds("echo y | sudo -u root rm /x", false),
            vec![Kind::ReadLogs, Kind::SudoRm]
        );
    }

    #[test]
    fn sudo_rm_cannot_be_auto() {
        let mut r = rules();
        for x in &mut r {
            x.1 = crate::store::Rule::Auto;
        }
        assert_eq!(judge("sudo rm /x", false, &r).gate, Gate::Ask);
        // An unknown command always asks.
        assert_eq!(judge("curl -fsS localhost", false, &r).gate, Gate::Ask);
        assert_eq!(judge("systemctl restart api", false, &r).gate, Gate::Auto);
    }

    #[test]
    fn masks_secrets() {
        let s = mask("DATABASE_URL=postgres://app:hunter2@db-primary/app\nPORT=8080");
        assert!(!s.contains("hunter2"), "{s}");
        assert!(s.contains("PORT=8080"));
        let s = mask("api_key: \"abc123def456\"");
        assert!(!s.contains("abc123"), "{s}");
        let s = mask("conn redis://:s3cr3t@cache:6379/0 ok");
        assert!(!s.contains("s3cr3t"), "{s}");
        let s =
            mask("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----");
        assert!(!s.contains("AAAA"));
        let s = mask("root:$6$abcdefgh$ijklmnopqrstuvwxyz:19000:0");
        assert!(!s.contains("ijklmnop"), "{s}");
        let s = mask("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.x");
        assert!(!s.contains("eyJhbG"), "{s}");
        let s = mask("token is ghp_abcdefghijklmnopqrstuvwxyz0123");
        assert!(s.contains(MASK) && !s.contains("ghp_"));
        assert_eq!(mask("panic at config.rs:41"), "panic at config.rs:41");
    }

    #[test]
    fn reads_plans() {
        let p = parse_plan("Here:\n```json\n{\"say\":\"ok\",\"steps\":[{\"cmd\":\" df -h \",\"why\":\"disk\"},{\"cmd\":\"\"}],\"done\":false}\n```").unwrap();
        assert_eq!(p.steps.len(), 1);
        assert_eq!(p.steps[0].cmd, "df -h");
        assert!(parse_plan("no plan").is_err());
    }

    #[test]
    fn endpoints() {
        assert_eq!(
            api_of("https://api.anthropic.com/v1/messages"),
            Api::Anthropic
        );
        assert_eq!(
            api_of("http://localhost:11434/v1/chat/completions"),
            Api::OpenAi
        );
        assert!(check_endpoint("https://api.openai.com/v1/chat/completions").is_ok());
        assert!(check_endpoint("http://localhost:11434/v1/chat/completions").is_ok());
        assert!(check_endpoint("http://localhost.evil.com/v1").is_err());
        assert!(check_endpoint("http://example.com/v1").is_err());
    }

    #[test]
    fn audit_chain() {
        let mut log = Vec::new();
        let mut prev = String::new();
        for (i, t) in ["a", "b", "c"].iter().enumerate() {
            let h = audit_hash(&prev, &i.to_string(), "s", "ran", t);
            log.push(AuditEntry {
                when: i.to_string(),
                server: "s".into(),
                what: "ran".into(),
                text: t.to_string(),
                hash: h.clone(),
            });
            prev = h;
        }
        assert_eq!(audit_broken(&log), None);
        log[1].text = "x".into();
        assert_eq!(audit_broken(&log), Some(1));
    }

    #[test]
    #[cfg(unix)]
    fn killable_runs_and_dies() {
        use super::{kill_script, shq, wrap_killable};
        use std::process::Command;
        let id = format!("test{}", std::process::id());
        let tmp = std::env::temp_dir();
        let out = Command::new("sh")
            .arg("-c")
            .arg(wrap_killable("echo 'it''s' \"$((1+1))\"; exit 3", &id))
            .env("TMPDIR", &tmp)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "its 2\n");
        assert_eq!(out.status.code(), Some(3));
        // A long step is killed with its children.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(wrap_killable("sleep 30; touch never", &id))
            .env("TMPDIR", &tmp)
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let k = Command::new("sh")
            .arg("-c")
            .arg(kill_script(&id))
            .env("TMPDIR", &tmp)
            .status()
            .unwrap();
        assert!(k.success());
        let t = std::time::Instant::now();
        let st = child.wait().unwrap();
        assert!(t.elapsed().as_secs() < 5);
        assert!(!st.success());
        assert_eq!(shq("a'b"), "'a'\\''b'");
    }

    #[test]
    fn clips_from_the_end() {
        let s = "a".repeat(10) + "END";
        assert!(clip(&s, 5).ends_with("aaEND"));
    }
}
