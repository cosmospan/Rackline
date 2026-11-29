//! Subscriptions through the provider's own command-line tool.
//!
//! Rackline never signs in to an AI account itself. If you have installed
//! the official Claude Code or Codex CLI and signed in to it with your own
//! subscription, Rackline can run it on this computer as the agent's model:
//! no tools of its own, just "here is the conversation, answer with a plan".

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use crate::agentcore::{Msg, Reply};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cli {
    Claude,
    Codex,
}

impl Cli {
    pub const ALL: [Cli; 2] = [Cli::Claude, Cli::Codex];

    pub fn bin(self) -> &'static str {
        match self {
            Cli::Claude => "claude",
            Cli::Codex => "codex",
        }
    }

    /// What the agent settings store as the endpoint.
    pub fn endpoint(self) -> &'static str {
        match self {
            Cli::Claude => "cli:claude",
            Cli::Codex => "cli:codex",
        }
    }

    pub fn from_endpoint(e: &str) -> Option<Cli> {
        Cli::ALL.into_iter().find(|c| c.endpoint() == e.trim())
    }

    pub fn product(self) -> &'static str {
        match self {
            Cli::Claude => "Claude Code",
            Cli::Codex => "Codex CLI",
        }
    }

    pub fn install(self) -> &'static str {
        match self {
            Cli::Claude => "npm install -g @anthropic-ai/claude-code",
            Cli::Codex => "npm install -g @openai/codex",
        }
    }

    pub fn sign_in(self) -> &'static str {
        match self {
            Cli::Claude => "run `claude` in Terminal and sign in with your Claude account",
            Cli::Codex => "run `codex` in Terminal and choose Sign in with ChatGPT",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Missing,
    /// Installed; `Some(true)` when we can see it is signed in, `None` when
    /// we cannot tell (for example a login kept in the macOS keychain).
    Installed {
        path: PathBuf,
        signed_in: Option<bool>,
    },
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// PATH as a login shell sees it, plus the usual install folders. Apps
/// started from the Dock or Finder get a bare PATH, and the CLIs are Node
/// scripts that also need `node` on it.
pub fn rich_path() -> &'static str {
    static P: OnceLock<String> = OnceLock::new();
    P.get_or_init(|| {
        let sep = if cfg!(windows) { ';' } else { ':' };
        let mut dirs: Vec<String> = Vec::new();
        #[cfg(unix)]
        if let Some(shell) = std::env::var_os("SHELL") {
            if let Ok(out) = std::process::Command::new(shell)
                .args(["-lc", "printf %s \"$PATH\""])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                dirs.extend(s.split(':').filter(|d| !d.is_empty()).map(String::from));
            }
        }
        if let Some(p) = std::env::var_os("PATH") {
            dirs.extend(std::env::split_paths(&p).map(|d| d.to_string_lossy().to_string()));
        }
        if let Some(h) = home() {
            for d in [
                ".local/bin",
                ".claude/local",
                ".npm-global/bin",
                ".bun/bin",
                ".volta/bin",
                ".cargo/bin",
                "AppData/Roaming/npm",
            ] {
                dirs.push(h.join(d).to_string_lossy().to_string());
            }
            if let Ok(rd) = std::fs::read_dir(h.join(".nvm/versions/node")) {
                for e in rd.flatten() {
                    dirs.push(e.path().join("bin").to_string_lossy().to_string());
                }
            }
        }
        for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
            dirs.push(d.into());
        }
        let mut seen = std::collections::HashSet::new();
        dirs.retain(|d| seen.insert(d.clone()));
        dirs.join(&sep.to_string())
    })
}

fn which(bin: &str) -> Option<PathBuf> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let names: Vec<String> = if cfg!(windows) {
        ["cmd", "exe", "ps1"]
            .iter()
            .map(|e| format!("{bin}.{e}"))
            .collect()
    } else {
        vec![bin.to_string()]
    };
    rich_path()
        .split(sep)
        .flat_map(|d| names.iter().map(move |n| Path::new(d).join(n)))
        .find(|p| p.is_file())
}

fn signed_in(cli: Cli) -> Option<bool> {
    let h = home()?;
    match cli {
        Cli::Claude => {
            if h.join(".claude/.credentials.json").is_file() {
                return Some(true);
            }
            let cfg = std::fs::read_to_string(h.join(".claude.json")).ok()?;
            if cfg.contains("\"oauthAccount\"") {
                Some(true)
            } else {
                None
            }
        }
        Cli::Codex => {
            let dir = std::env::var_os("CODEX_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| h.join(".codex"));
            Some(dir.join("auth.json").is_file())
        }
    }
}

pub fn detect(cli: Cli) -> Status {
    match which(cli.bin()) {
        None => Status::Missing,
        Some(path) => Status::Installed {
            path,
            signed_in: signed_in(cli),
        },
    }
}

/// The conversation as one prompt, for tools that take a single message.
pub fn transcript(msgs: &[Msg]) -> String {
    let mut s = String::from("The conversation so far:\n\n");
    for m in msgs {
        let who = if m.role == "assistant" {
            "You (agent)"
        } else {
            "Rackline / the person"
        };
        s.push_str(&format!("### {who}\n{}\n\n", m.content));
    }
    s.push_str(
        "Write your next reply now. Answer with the JSON object only, no code fences, \
         and do not use any tools: Rackline runs the commands, not you.",
    );
    s
}

/// Claude Code's `--output-format json` answer.
pub fn parse_claude(stdout: &str) -> Result<Reply, String> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim())
        .map_err(|_| "Claude Code answered something Rackline could not read.".to_string())?;
    let text = v["result"].as_str().unwrap_or("").to_string();
    if v["is_error"].as_bool() == Some(true) {
        return Err(explain(Cli::Claude, &text));
    }
    let u = &v["usage"];
    Ok(Reply {
        text,
        tokens: u["input_tokens"].as_u64().unwrap_or(0) + u["output_tokens"].as_u64().unwrap_or(0),
    })
}

/// Turn a CLI's error into what to do about it.
pub fn explain(cli: Cli, err: &str) -> String {
    let e = err.to_lowercase();
    if e.contains("login")
        || e.contains("log in")
        || e.contains("sign in")
        || e.contains("not authenticated")
        || e.contains("unauthorized")
        || e.contains("401")
        || e.contains("auth")
    {
        format!(
            "{} is not signed in. To fix it, {}.",
            cli.product(),
            cli.sign_in()
        )
    } else if e.contains("rate") || e.contains("usage limit") || e.contains("limit reached") {
        format!(
            "Your plan's usage limit is reached in {}. Try again later.",
            cli.product()
        )
    } else if err.trim().is_empty() {
        format!("{} stopped without an answer.", cli.product())
    } else {
        let tail: String = err
            .trim()
            .lines()
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "{} said: {}",
            cli.product(),
            crate::agentcore::clip(&tail, 300)
        )
    }
}

/// Ask the installed CLI for the next plan.
pub async fn ask(cli: Cli, model: &str, system: &str, msgs: &[Msg]) -> Result<Reply, String> {
    let Status::Installed { path, .. } = detect(cli) else {
        return Err(format!(
            "{} is not installed on this computer. Install it with `{}`, then {}.",
            cli.product(),
            cli.install(),
            cli.sign_in()
        ));
    };
    let work = std::env::temp_dir();
    let out_file = work.join(format!("rackline-codex-{}.txt", std::process::id()));
    let mut cmd = tokio::process::Command::new(&path);
    cmd.current_dir(&work)
        .env("PATH", rich_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let prompt = match cli {
        Cli::Claude => {
            cmd.args([
                "-p",
                "--output-format",
                "json",
                "--tools",
                "",
                "--strict-mcp-config",
                "--no-session-persistence",
                "--system-prompt",
                system,
            ]);
            if !model.trim().is_empty() {
                cmd.args(["--model", model.trim()]);
            }
            transcript(msgs)
        }
        Cli::Codex => {
            cmd.args([
                "exec",
                "--skip-git-repo-check",
                "--sandbox",
                "read-only",
                "--color",
                "never",
            ]);
            if !model.trim().is_empty() {
                cmd.args(["-m", model.trim()]);
            }
            cmd.arg("--output-last-message").arg(&out_file).arg("-");
            format!("{system}\n\n{}", transcript(msgs))
        }
    };
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Could not start {}: {e}", cli.product()))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(prompt.as_bytes()).await;
    }
    let out = tokio::time::timeout(Duration::from_secs(300), child.wait_with_output())
        .await
        .map_err(|_| format!("{} took longer than 5 minutes.", cli.product()))?
        .map_err(|e| format!("{} failed: {e}", cli.product()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    match cli {
        Cli::Claude => {
            if stdout.trim().is_empty() {
                return Err(explain(cli, &stderr));
            }
            parse_claude(&stdout)
        }
        Cli::Codex => {
            let text = std::fs::read_to_string(&out_file).unwrap_or_default();
            let _ = std::fs::remove_file(&out_file);
            if !out.status.success() || text.trim().is_empty() {
                return Err(explain(cli, &format!("{stderr}\n{stdout}")));
            }
            Ok(Reply { text, tokens: 0 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_round_trip() {
        for c in Cli::ALL {
            assert_eq!(Cli::from_endpoint(c.endpoint()), Some(c));
        }
        assert_eq!(Cli::from_endpoint("https://api.openai.com"), None);
    }

    #[test]
    fn claude_json_is_read() {
        let ok = r#"{"type":"result","is_error":false,"result":"{\"say\":\"hi\",\"steps\":[],\"done\":true}","usage":{"input_tokens":10,"output_tokens":5}}"#;
        let r = parse_claude(ok).unwrap();
        assert!(r.text.contains("\"say\""));
        assert_eq!(r.tokens, 15);
        let bad =
            r#"{"type":"result","is_error":true,"result":"Invalid API key · Please run /login"}"#;
        assert!(parse_claude(bad).unwrap_err().contains("not signed in"));
    }

    #[test]
    fn transcript_keeps_turns() {
        let t = transcript(&[
            Msg {
                role: "user".into(),
                content: "why 502?".into(),
            },
            Msg {
                role: "assistant".into(),
                content: "{}".into(),
            },
        ]);
        assert!(t.contains("why 502?") && t.contains("You (agent)"));
    }
}
