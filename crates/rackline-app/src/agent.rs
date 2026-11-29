//! The AI agent seat (screen 10): bring your own model and key, one server,
//! one shell, and your rules between them. Every command is shown before it
//! runs; nothing that changes the server runs without your yes.

use std::time::{Duration, Instant};

use gpui_kit::prelude::*;
use gpui_kit::*;

use crate::agentcore::{self as ac, AuditEntry, Gate, Msg, Verdict};
use crate::field::FieldId;
use crate::live::rt;
use crate::providers::{self, Cli};
use crate::rack::c;
use crate::server::{glass, glow_button, side_panel};
use crate::store::{AgentSettings, Rule};
use crate::theme::{Mode, MONO};
use crate::{icon, Rackline};

/// Most rounds the agent may take on its own before it waits for you.
const MAX_ROUNDS: u8 = 4;

#[derive(Clone, PartialEq)]
pub enum StepState {
    Pending,
    Running,
    Ran { ok: bool, out: String },
    Blocked,
    Skipped,
}

#[derive(Clone)]
pub struct Step {
    pub cmd: String,
    pub why: String,
    pub verdict: Verdict,
    pub state: StepState,
    pub approved: bool,
}

pub struct AgentRun {
    pub ix: usize,
    /// What the model has seen: your words, its plans, the results.
    pub msgs: Vec<Msg>,
    /// The chat on the left: (yours, text).
    pub chat: Vec<(bool, String)>,
    pub steps: Vec<Step>,
    pub busy: Option<String>,
    pub error: Option<String>,
    pub tokens: u64,
    pub sel: Option<usize>,
    /// The agent's shell: command, masked output, ok.
    pub shell: Vec<(String, String, bool)>,
    pub last_at: Instant,
    pub task: Option<tokio::task::AbortHandle>,
    /// Bumped by Stop, so late results are dropped.
    pub gen: u64,
    /// Results not yet sent to the model.
    pub results: Vec<String>,
    pub rounds: u8,
    pub demo: bool,
    /// The running step's server and pid-file id, so Esc can kill it there.
    pub kill: Option<(std::sync::Arc<rackline_ssh::Connection>, String)>,
    pub chat_scroll: ScrollHandle,
    pub chat_seen: usize,
}

impl AgentRun {
    fn new(ix: usize) -> Self {
        Self {
            ix,
            msgs: vec![],
            chat: vec![],
            steps: vec![],
            busy: None,
            error: None,
            tokens: 0,
            sel: None,
            shell: vec![],
            last_at: Instant::now(),
            task: None,
            gen: 0,
            results: vec![],
            rounds: 0,
            demo: false,
            kill: None,
            chat_scroll: ScrollHandle::new(),
            chat_seen: 0,
        }
    }

    fn pending(&self) -> Vec<usize> {
        (0..self.steps.len())
            .filter(|&i| self.steps[i].state == StepState::Pending)
            .collect()
    }

    fn waiting(&self) -> Vec<usize> {
        self.pending()
            .into_iter()
            .filter(|&i| self.steps[i].verdict.gate == Gate::Ask && !self.steps[i].approved)
            .collect()
    }
}

fn demo_run(ix: usize, rules: &[(String, Rule)]) -> AgentRun {
    let mut r = AgentRun::new(ix);
    r.demo = true;
    r.chat = vec![
        (true, "api.example.com is throwing 502s since the deploy. Fix it?".into()),
        (
            false,
            "I read the nginx and api logs (read-only, already allowed). The api service crashed after deploy: DATABASE_URL is missing from the new .env.\n\nI wrote a 4-step plan. Two steps change the server, so I need you to approve them.".into(),
        ),
    ];
    let step = |cmd: &str, why: &str, state: StepState| Step {
        cmd: cmd.into(),
        why: why.into(),
        verdict: ac::judge(cmd, false, rules),
        state,
        approved: false,
    };
    r.steps = vec![
        step(
            "journalctl -u api --since \"-30 min\" | tail -40",
            "Found: panic at config.rs:41, DATABASE_URL not set",
            StepState::Ran {
                ok: true,
                out: "panic: DATABASE_URL not set (config.rs:41)\napi.service: Main process exited, status=101".into(),
            },
        ),
        step(
            "diff /srv/api/.env /srv/api/releases/prev/.env",
            "1 line dropped in the new release. Value is masked from the agent.",
            StepState::Ran {
                ok: true,
                out: format!("> DATABASE_URL=postgres://{}@db-primary/app", ac::MASK),
            },
        ),
        step(
            "sudo -n cp /srv/api/.env /srv/api/.env.bak && grep '^DATABASE_URL=' /srv/api/releases/prev/.env | sudo -n tee -a /srv/api/.env",
            "Copies the line from the previous release. A backup of .env is kept.",
            StepState::Pending,
        ),
        step(
            "sudo -n systemctl restart api && curl -fsS localhost:8080/health",
            "About 2 s of downtime. Rolls back to the old .env if health fails.",
            StepState::Pending,
        ),
        step(
            "sudo rm -rf /srv/api/releases/2024-*",
            "Agent suggested tidying old releases. Blocked by your rule \"sudo rm · never\".",
            StepState::Blocked,
        ),
    ];
    r.shell = vec![(
        "journalctl -u api --since \"-30 min\"".into(),
        "panic: DATABASE_URL not set (config.rs:41)\napi.service: Main process exited, status=101"
            .into(),
        false,
    )];
    r.tokens = 3100;
    r.sel = Some(2);
    r.last_at = Instant::now() - Duration::from_secs(12);
    r
}

fn rule_label(r: Rule) -> &'static str {
    match r {
        Rule::Auto => "auto",
        Rule::Ask => "ask",
        Rule::Never => "never",
        Rule::Masked => "masked",
    }
}

fn short_tokens(n: u64) -> String {
    if n >= 1000 {
        format!("{:.1}k", n as f64 / 1000.)
    } else {
        n.to_string()
    }
}

impl Rackline {
    fn agent_settings(&self) -> &AgentSettings {
        &self.data.settings.agent
    }

    /// Append to the hash-chained audit log in the vault.
    fn audit(&mut self, server: &str, what: &str, text: &str) {
        if self.fleet.iter().any(|u| u.is_demo()) && self.session.is_none() {
            return;
        }
        let when = jiff::ZonedDateTime::now()
            .strftime("%Y-%m-%d %H:%M:%S")
            .to_string();
        let text = ac::clip(text, 4000);
        let prev = self
            .data
            .audit
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_default();
        let hash = ac::audit_hash(&prev, &when, server, what, &text);
        self.data.audit.push(AuditEntry {
            when,
            server: server.into(),
            what: what.into(),
            text,
            hash,
        });
        self.save_vault();
    }

    fn agent_ready(&self) -> bool {
        let a = self.agent_settings();
        a.enabled
            && !a.endpoint.trim().is_empty()
            && (!a.model.trim().is_empty() || Cli::from_endpoint(&a.endpoint).is_some())
    }

    fn agent_toast(&mut self, msg: impl Into<String>, cx: &mut Context<Self>) {
        self.toast = Some(msg.into());
        cx.notify();
    }

    // ------------------------------------------------------------ setup

    pub fn agent_open_setup(&mut self, cx: &mut Context<Self>) {
        let a = self.agent_settings().clone();
        for (id, v) in [
            (FieldId::AgentEndpoint, a.endpoint.clone()),
            (FieldId::AgentModel, a.model.clone()),
        ] {
            if let Some(f) = self.fields.get_mut(&id) {
                f.text = zeroize::Zeroizing::new(v);
            }
        }
        if let Some(f) = self.fields.get_mut(&FieldId::AgentKey) {
            f.clear();
        }
        self.agent_setup = true;
        self.agent_msg = None;
        self.agent_test = None;
        self.agent_clis = None;
        cx.notify();
    }

    pub fn agent_save_setup(&mut self, cx: &mut Context<Self>) {
        let endpoint = self.fields[&FieldId::AgentEndpoint]
            .as_str()
            .trim()
            .to_string();
        let mut model = self.fields[&FieldId::AgentModel]
            .as_str()
            .trim()
            .to_string();
        let key = self.fields[&FieldId::AgentKey].as_str().trim().to_string();
        if let Err(e) = ac::check_endpoint(&endpoint) {
            self.agent_msg = Some(e);
            cx.notify();
            return;
        }
        if model.is_empty() && ac::api_of(&endpoint) == ac::Api::Anthropic {
            model = "claude-opus-5-5".into();
        }
        let cli = Cli::from_endpoint(&endpoint);
        if model.is_empty() && cli.is_none() {
            self.agent_msg = Some("Name the model to use.".into());
            cx.notify();
            return;
        }
        let have_key = !key.is_empty() || !self.agent_settings().api_key.is_empty();
        if cli.is_none() && ac::api_of(&endpoint) == ac::Api::Anthropic && !have_key {
            self.agent_msg = Some("Paste your API key. It is kept only inside the vault.".into());
            cx.notify();
            return;
        }
        let a = &mut self.data.settings.agent;
        a.endpoint = endpoint;
        a.model = model;
        if !key.is_empty() {
            a.api_key = key;
        }
        a.enabled = true;
        if let Some(f) = self.fields.get_mut(&FieldId::AgentKey) {
            f.clear();
        }
        self.save_vault();
        self.agent_setup = false;
        self.agent_msg = None;
        cx.notify();
    }

    fn agent_turn_off(&mut self, forget: bool, cx: &mut Context<Self>) {
        self.agent_stop(cx);
        let a = &mut self.data.settings.agent;
        a.enabled = false;
        if forget {
            a.api_key.clear();
        }
        self.save_vault();
        self.agent = None;
        self.agent_setup = true;
        cx.notify();
    }

    fn cycle_rule(&mut self, i: usize, cx: &mut Context<Self>) {
        let Some((name, r)) = self.data.settings.agent.rules.get(i).cloned() else {
            return;
        };
        let next = match (name.as_str(), r) {
            (_, Rule::Masked) => return,
            // Deleting as root can be asked for, never automatic.
            ("sudo rm", Rule::Ask) => Rule::Never,
            ("sudo rm", _) => Rule::Ask,
            (_, Rule::Auto) => Rule::Ask,
            (_, Rule::Ask) => Rule::Never,
            (_, Rule::Never) => Rule::Auto,
        };
        self.data.settings.agent.rules[i].1 = next;
        self.save_vault();
        // Pending steps follow the new rules at once.
        let rules = self.data.settings.agent.rules.clone();
        if let Some(run) = self.agent.as_mut() {
            let root = self
                .fleet
                .get(run.ix)
                .is_some_and(|u| u.server.user == "root");
            for s in &mut run.steps {
                if matches!(s.state, StepState::Pending | StepState::Blocked) {
                    s.verdict = ac::judge(&s.cmd, root, &rules);
                    s.state = if s.verdict.gate == Gate::Never {
                        StepState::Blocked
                    } else {
                        StepState::Pending
                    };
                }
            }
        }
        cx.notify();
    }

    // -------------------------------------------------------------- run

    pub fn agent_send(&mut self, cx: &mut Context<Self>) {
        let text = self.fields[&FieldId::AgentAsk].as_str().trim().to_string();
        if text.is_empty() {
            return;
        }
        if text.eq_ignore_ascii_case("stop") {
            if let Some(f) = self.fields.get_mut(&FieldId::AgentAsk) {
                f.clear();
            }
            self.agent_stop(cx);
            return;
        }
        if self.agent.as_ref().is_some_and(|r| r.demo) {
            return self.agent_toast("Demo rack: the agent does not run here.", cx);
        }
        if !self.agent_ready() {
            self.agent_open_setup(cx);
            return;
        }
        if self.agent.as_ref().is_some_and(|r| r.busy.is_some()) {
            return self.agent_toast("The agent is busy. Press Esc to stop it first.", cx);
        }
        let ix = self.selected;
        if self.fleet.get(ix).is_none() {
            return;
        }
        if self.live.get(&ix).and_then(|l| l.conn.clone()).is_none() {
            return self.agent_toast(
                format!("{} is not connected yet.", self.fleet[ix].server.name),
                cx,
            );
        }
        if let Some(f) = self.fields.get_mut(&FieldId::AgentAsk) {
            f.clear();
        }
        let server = self.fleet[ix].server.name.clone();
        let run = match self.agent.as_mut() {
            Some(r) if r.ix == ix => r,
            _ => {
                self.agent = Some(AgentRun::new(ix));
                self.agent.as_mut().expect("just set")
            }
        };
        let masked = ac::mask(&text);
        run.chat.push((true, masked.clone()));
        let mut content = String::new();
        if !run.results.is_empty() {
            content.push_str("Results since your last plan:\n");
            content.push_str(&run.results.join("\n\n"));
            content.push_str("\n\n");
            run.results.clear();
        }
        content.push_str(&masked);
        run.msgs.push(Msg {
            role: "user".into(),
            content,
        });
        run.rounds = 0;
        run.error = None;
        // Steps you did not approve are dropped once you ask something new.
        run.steps.retain(|s| s.state != StepState::Pending);
        self.audit(&server, "prompt", &masked);
        self.agent_call(cx);
    }

    fn agent_call(&mut self, cx: &mut Context<Self>) {
        let a = self.agent_settings().clone();
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        let u = &self.fleet[run.ix];
        let system = ac::system_prompt(
            &u.server.name,
            &u.server.user,
            u.facts.os.as_deref().unwrap_or("Linux"),
            &a.rules,
        );
        run.busy = Some("Thinking".into());
        run.last_at = Instant::now();
        let msgs = run.msgs.clone();
        let gen = run.gen;
        let ep = self.epoch;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let r = rt()
                .spawn(async move {
                    ac::ask_model(&a.endpoint, &a.model, &a.api_key, &system, &msgs).await
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                let Some(run) = this.agent.as_mut() else {
                    return;
                };
                if run.gen != gen {
                    return;
                }
                run.busy = None;
                let reply = match r {
                    Ok(Ok(x)) => x,
                    Ok(Err(e)) => {
                        run.error = Some(e);
                        cx.notify();
                        return;
                    }
                    Err(e) => {
                        run.error = Some(e.to_string());
                        cx.notify();
                        return;
                    }
                };
                run.tokens += reply.tokens;
                this.agent_plan(reply.text, cx);
            });
        })
        .detach();
    }

    fn agent_plan(&mut self, text: String, cx: &mut Context<Self>) {
        let rules = self.agent_settings().rules.clone();
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        let plan = match ac::parse_plan(&text) {
            Ok(p) => p,
            Err(e) => {
                run.error = Some(e);
                cx.notify();
                return;
            }
        };
        let root = self.fleet[run.ix].server.user == "root";
        let server = self.fleet[run.ix].server.name.clone();
        run.msgs.push(Msg {
            role: "assistant".into(),
            content: serde_json::to_string(&plan).unwrap_or(text),
        });
        if !plan.say.trim().is_empty() {
            run.chat.push((false, ac::mask(plan.say.trim())));
        }
        // A new plan replaces steps that were waiting.
        run.steps.retain(|s| s.state != StepState::Pending);
        let mut blocked = vec![];
        for p in &plan.steps {
            let verdict = ac::judge(&p.cmd, root, &rules);
            let state = if verdict.gate == Gate::Never {
                blocked.push(p.cmd.clone());
                StepState::Blocked
            } else {
                StepState::Pending
            };
            run.steps.push(Step {
                cmd: p.cmd.clone(),
                why: p.why.clone(),
                verdict,
                state,
                approved: false,
            });
        }
        run.sel = run
            .waiting()
            .first()
            .copied()
            .or(run.steps.len().checked_sub(1));
        let summary = plan
            .steps
            .iter()
            .map(|s| s.cmd.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let say = plan.say.clone();
        self.audit(&server, "plan", &format!("{say}\n{summary}"));
        for b in blocked {
            self.audit(&server, "blocked", &b);
            if let Some(run) = self.agent.as_mut() {
                run.results
                    .push(format!("$ {b}\n(refused by the person's rules, not run)"));
            }
        }
        self.agent_next(cx);
    }

    /// Run the next step that may run, or hand results back to the model.
    fn agent_next(&mut self, cx: &mut Context<Self>) {
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        if run.busy.is_some() {
            return;
        }
        let next = run.pending().into_iter().next();
        match next {
            Some(i) if run.steps[i].verdict.gate == Gate::Auto || run.steps[i].approved => {
                self.agent_run_step(i, cx)
            }
            _ if !run.results.is_empty() && run.rounds < MAX_ROUNDS => {
                run.rounds += 1;
                let mut content = String::from("Results:\n");
                content.push_str(&run.results.join("\n\n"));
                if next.is_some() {
                    content.push_str(
                        "\n\nYour steps that were waiting for approval are withdrawn. Send the steps still needed, given these results.",
                    );
                }
                run.results.clear();
                run.msgs.push(Msg {
                    role: "user".into(),
                    content,
                });
                self.agent_call(cx);
            }
            _ => cx.notify(),
        }
    }

    fn agent_run_step(&mut self, i: usize, cx: &mut Context<Self>) {
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        let ix = run.ix;
        let Some(conn) = self.live.get(&ix).and_then(|l| l.conn.clone()) else {
            run.error = Some(format!("{} is not connected.", self.fleet[ix].server.name));
            cx.notify();
            return;
        };
        let step = run.steps[i].clone();
        run.steps[i].state = StepState::Running;
        run.sel = Some(i);
        run.busy = Some(format!("Running step {}", i + 1));
        run.last_at = Instant::now();
        let gen = run.gen;
        let ep = self.epoch;
        let server = self.fleet[ix].server.name.clone();
        let limit = if step.verdict.read_only { 60 } else { 300 };
        let id = ac::run_id();
        let cmd = ac::wrap_killable(&step.cmd, &id);
        run.kill = Some((conn.clone(), id));
        let h = rt().spawn(async move { conn.exec(&cmd, Duration::from_secs(limit)).await });
        run.task = Some(h.abort_handle());
        self.audit(
            &server,
            "ran",
            &format!(
                "{}{}",
                step.cmd,
                if step.approved {
                    "  (approved)"
                } else {
                    "  (auto)"
                }
            ),
        );
        cx.notify();
        cx.spawn(async move |this, cx| {
            let r = h.await;
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                let Some(run) = this.agent.as_mut() else {
                    return;
                };
                if run.gen != gen {
                    return;
                }
                run.task = None;
                run.kill = None;
                run.busy = None;
                run.last_at = Instant::now();
                let (ok, out, code) = match r {
                    Ok(Ok(o)) => {
                        let mut s = o.stdout.clone();
                        if !o.stderr.trim().is_empty() {
                            if !s.is_empty() && !s.ends_with('\n') {
                                s.push('\n');
                            }
                            s.push_str(&o.stderr);
                        }
                        (
                            o.ok(),
                            s,
                            o.status.map(|c| c.to_string()).unwrap_or("?".into()),
                        )
                    }
                    Ok(Err(e)) => (false, e.to_string(), "error".into()),
                    Err(e) => (false, e.to_string(), "error".into()),
                };
                let out = ac::clip(&ac::mask(out.trim_end()), 6000);
                run.steps[i].state = StepState::Ran {
                    ok,
                    out: out.clone(),
                };
                run.shell.push((step.cmd.clone(), out.clone(), ok));
                if run.shell.len() > 20 {
                    run.shell.remove(0);
                }
                run.results.push(format!(
                    "$ {}\n(exit {code})\n{}",
                    step.cmd,
                    ac::clip(&out, 4000)
                ));
                if !ok {
                    // A failed step stops everything after it.
                    for s in &mut run.steps {
                        s.approved = false;
                    }
                }
                this.audit(
                    &server,
                    "output",
                    &format!("{} (exit {code})\n{out}", step.cmd),
                );
                this.agent_next(cx);
            });
        })
        .detach();
    }

    fn agent_approve(&mut self, steps: Vec<usize>, cx: &mut Context<Self>) {
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        if run.demo {
            return self.agent_toast("Demo rack: the agent does not run here.", cx);
        }
        for i in steps {
            if let Some(s) = run.steps.get_mut(i) {
                if s.state == StepState::Pending && s.verdict.gate != Gate::Never {
                    s.approved = true;
                }
            }
        }
        run.rounds = 0;
        self.agent_next(cx);
    }

    fn agent_skip(&mut self, i: usize, cx: &mut Context<Self>) {
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        if run.demo {
            return self.agent_toast("Demo rack: the agent does not run here.", cx);
        }
        let Some(s) = run.steps.get_mut(i) else {
            return;
        };
        if s.state != StepState::Pending {
            return;
        }
        s.state = StepState::Skipped;
        let cmd = s.cmd.clone();
        run.results
            .push(format!("$ {cmd}\n(skipped by the person, not run)"));
        let server = self.fleet[run.ix].server.name.clone();
        self.audit(&server, "skipped", &cmd);
        cx.notify();
    }

    /// Esc: kill the agent's shell at once, mid-command, and stop thinking.
    pub fn agent_stop(&mut self, cx: &mut Context<Self>) {
        let Some(run) = self.agent.as_mut() else {
            return;
        };
        if run.busy.is_none() && run.task.is_none() && !run.steps.iter().any(|s| s.approved) {
            return;
        }
        run.gen += 1;
        if let Some(t) = run.task.take() {
            t.abort();
        }
        // Kill the step's whole process group on the server too.
        if let Some((conn, id)) = run.kill.take() {
            let script = ac::kill_script(&id);
            rt().spawn(async move {
                let _ = conn.exec(&script, Duration::from_secs(15)).await;
            });
        }
        run.busy = None;
        for s in &mut run.steps {
            s.approved = false;
            if s.state == StepState::Running {
                s.state = StepState::Ran {
                    ok: false,
                    out: "Stopped by you.".into(),
                };
            }
        }
        run.chat
            .push((false, "Stopped. Nothing else runs until you say so.".into()));
        let server = self.fleet[run.ix].server.name.clone();
        self.audit(&server, "stopped", "Esc");
        cx.notify();
    }

    pub fn agent_busy(&self) -> bool {
        self.agent
            .as_ref()
            .is_some_and(|r| r.busy.is_some() || r.task.is_some())
    }

    // ----------------------------------------------------------- screen

    fn ensure_agent(&mut self) {
        let ix = self.selected;
        let demo = self.fleet.get(ix).is_some_and(|u| u.is_demo());
        if demo && self.agent.is_none() {
            self.agent = Some(demo_run(ix, &self.data.settings.agent.rules.clone()));
        }
    }

    pub fn agent_sidebar(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        self.ensure_agent();
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let a = self.agent_settings().clone();
        let run = self.agent.as_ref();
        let server = self
            .fleet
            .get(run.map(|r| r.ix).unwrap_or(self.selected))
            .map(|u| u.server.name.clone())
            .unwrap_or_default();

        let head = div()
            .id("agent-head")
            .flex()
            .items_center()
            .gap(px(12.))
            .pb(px(14.))
            .cursor_pointer()
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.agent_open_setup(cx)))
            .child(
                div()
                    .size(px(36.))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t.accent.opacity(0.5))
                    .bg(t.accent_soft)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icon("bot", 17., t.accent)),
            )
            .child(
                div()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Agent"),
                    )
                    .child(
                        div()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.muted)
                            .child(if a.enabled {
                                provider_label(&a)
                            } else {
                                "off · pick a model to start".into()
                            }),
                    ),
            )
            .child(div().flex_1())
            .child(
                div()
                    .flex_none()
                    .size(px(26.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icon("settings", 13., t.muted)),
            );

        // Chat.
        let bubbles = run
            .map(|r| r.chat.clone())
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(i, (mine, text))| {
                let b = div()
                    .px(px(13.))
                    .py(px(10.))
                    .rounded(px(12.))
                    .border_1()
                    .text_size(px(12.5))
                    .line_height(px(18.))
                    .text_color(t.ink);
                if mine {
                    div().pl(px(30.)).child(
                        b.border_color(t.glass_line)
                            .bg(if dark {
                                hsla(0., 0., 1., 0.04)
                            } else {
                                hsla(0., 0., 1., 0.8)
                            })
                            .child(text),
                    )
                } else {
                    div().child(
                        b.border_color(t.accent.opacity(0.35))
                            .bg(t.accent.opacity(0.05))
                            .text_color(if dark { c(0xD8D2C6) } else { t.ink })
                            .children(
                                text.split("\n\n")
                                    .map(|p| div().pb(px(6.)).child(p.to_string()))
                                    .collect::<Vec<_>>(),
                            ),
                    )
                }
                .id(("bubble", i))
            })
            .collect::<Vec<_>>();
        if let Some(r) = self.agent.as_mut() {
            if r.chat.len() != r.chat_seen {
                r.chat_seen = r.chat.len();
                r.chat_scroll.scroll_to_bottom();
            }
        }
        let run = self.agent.as_ref();
        let status = run.and_then(|r| r.busy.clone());
        let error = run.and_then(|r| r.error.clone());
        let scroll = run.map(|r| r.chat_scroll.clone()).unwrap_or_default();
        let chat = div()
            .id("agent-chat")
            .track_scroll(&scroll)
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(10.))
            .children(bubbles)
            .when(run.is_none_or(|r| r.chat.is_empty()), |d| {
                d.child(
                    div()
                        .text_size(px(12.5))
                        .line_height(px(18.))
                        .text_color(t.muted)
                        .child(format!(
                            "Ask about {server}: \u{201c}why is nginx returning 502?\u{201d} The agent reads first, and asks before it changes anything."
                        )),
                )
            })
            .when_some(status, |d, s| {
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .text_size(px(12.))
                        .text_color(t.accent)
                        .child(icon("loader", 12., t.accent))
                        .child(format!("{s}… Esc stops it")),
                )
            })
            .when_some(error, |d, e| {
                d.child(
                    div()
                        .px(px(12.))
                        .py(px(9.))
                        .rounded(px(10.))
                        .border_1()
                        .border_color(t.danger.opacity(0.5))
                        .bg(t.danger.opacity(0.08))
                        .text_size(px(12.))
                        .text_color(t.danger)
                        .child(e),
                )
            });

        // Seat rules.
        let rules = a.rules.clone();
        let chips = rules.into_iter().enumerate().map(|(i, (name, r))| {
            let col = match r {
                Rule::Auto => t.ok,
                Rule::Ask => t.warn,
                Rule::Never | Rule::Masked => t.danger,
            };
            div()
                .id(("rule", i))
                .flex()
                .items_center()
                .gap(px(8.))
                .h(px(28.))
                .px(px(11.))
                .rounded(px(7.))
                .border_1()
                .border_color(t.glass_line)
                .bg(if dark {
                    hsla(0., 0., 0., 0.3)
                } else {
                    hsla(0., 0., 1., 0.7)
                })
                .font_family(MONO)
                .text_size(px(11.))
                .text_color(t.ink)
                .when(r != Rule::Masked, |d| d.cursor_pointer())
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.cycle_rule(i, cx)))
                .child(div().size(px(6.)).rounded_full().bg(col))
                .child(format!("{name} · {}", rule_label(r)))
        });
        let rules_card = glass(&t)
            .p(px(14.))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .font_family(MONO)
                    .text_size(px(9.5))
                    .text_color(t.muted)
                    .child(format!("SEAT RULES ON {}", server.to_uppercase())),
            )
            .child(div().flex().flex_wrap().gap(px(7.)).children(chips))
            .child(
                div()
                    .text_size(px(10.5))
                    .text_color(t.faint)
                    .child("Click a rule to change it. sudo rm is never automatic."),
            );

        let note = glass(&t)
            .px(px(14.))
            .py(px(11.))
            .text_size(px(11.5))
            .line_height(px(17.))
            .text_color(t.muted)
            .child(format!(
                "The agent never sees your keys or the vault. It gets one host, one shell, and a rule list you control. Secrets are shown to it as {}.",
                "••••"
            ));

        // Ask box.
        let focused = self.focused(FieldId::AgentAsk, window);
        let tokens = run.map(|r| r.tokens).unwrap_or(0);
        let model = if !a.model.is_empty() {
            a.model.clone()
        } else if let Some(c) = Cli::from_endpoint(&a.endpoint) {
            c.product().to_string()
        } else {
            "your model".to_string()
        };
        let ask = div()
            .rounded(px(14.))
            .border_1()
            .border_color(if focused {
                t.accent.opacity(0.6)
            } else {
                t.glass_line
            })
            .bg(if dark {
                hsla(0., 0., 0., 0.35)
            } else {
                hsla(0., 0., 1., 0.85)
            })
            .p(px(10.))
            .flex()
            .flex_col()
            .gap(px(10.))
            .child(
                self.input(FieldId::AgentAsk, false, 13., window, cx)
                    .min_h(px(34.))
                    .px(px(4.))
                    .flex()
                    .items_center(),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(crate::server::chip(
                        &t, "sparkles", t.accent, model, t.muted,
                    ))
                    .child(crate::server::chip(
                        &t,
                        "server",
                        t.muted,
                        server.clone(),
                        t.muted,
                    ))
                    .child(div().flex_1())
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.faint)
                            .child(short_tokens(tokens)),
                    )
                    .child(
                        div()
                            .id("agent-send")
                            .size(px(28.))
                            .rounded(px(8.))
                            .bg(t.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, _, cx| this.agent_send(cx)),
                            )
                            .child(icon("arrow-up", 14., c(0x1A1204))),
                    ),
            );

        side_panel(&t)
            .w(px(330.))
            .gap(px(12.))
            .child(head)
            .child(chat)
            .child(rules_card)
            .child(note)
            .child(ask)
            .into_any_element()
    }

    /// The setup page shows instead of the seat: nothing is set up yet, or
    /// you asked to change it.
    pub fn agent_in_setup(&self) -> bool {
        self.agent_setup || (self.agent.is_none() && !self.agent_ready())
    }

    pub fn agent_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        self.ensure_agent();
        if self.agent_in_setup() {
            if !self.agent_setup && self.fields[&FieldId::AgentEndpoint].as_str().is_empty() {
                let a = self.agent_settings().clone();
                if let Some(f) = self.fields.get_mut(&FieldId::AgentEndpoint) {
                    f.text = zeroize::Zeroizing::new(a.endpoint.clone());
                }
                if let Some(f) = self.fields.get_mut(&FieldId::AgentModel) {
                    let m = if a.model.is_empty() && ac::api_of(&a.endpoint) == ac::Api::Anthropic {
                        "claude-opus-5-5".to_string()
                    } else {
                        a.model.clone()
                    };
                    f.text = zeroize::Zeroizing::new(m);
                }
            }
            return self.agent_setup_screen(window, cx);
        }
        let t = self.theme;
        let ix = self.agent.as_ref().map(|r| r.ix).unwrap_or(self.selected);
        let Some(u) = self.fleet.get(ix) else {
            return div().into_any_element();
        };
        let name = u.server.name.clone();
        let user = u.server.user.clone();
        let empty = AgentRun::new(ix);
        let run = self.agent.as_ref().unwrap_or(&empty);
        let waiting = run.waiting();
        let busy = run.busy.clone();
        let done = run
            .steps
            .iter()
            .filter(|s| matches!(s.state, StepState::Ran { .. }))
            .count();
        let blocked = run
            .steps
            .iter()
            .filter(|s| s.state == StepState::Blocked)
            .count();
        let state = if let Some(b) = &busy {
            b.to_uppercase()
        } else if !waiting.is_empty() {
            "WAITING ON YOU".into()
        } else {
            "IDLE".into()
        };

        let hero = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().size(px(7.)).rounded_full().bg(t.accent))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.accent)
                            .child(format!("GUARDED SEAT · {} · {state}", name.to_uppercase())),
                    ),
            )
            .child(
                div()
                    .text_size(px(36.))
                    .line_height(px(42.))
                    .font_weight(FontWeight::BOLD)
                    .text_color(t.ink)
                    .child("The agent drives. You hold the brake."),
            )
            .child(div().text_size(px(13.)).text_color(t.muted).child(
                "Every command is shown before it runs. Nothing that changes the server runs without your yes.",
            ));

        // Plan.
        let rows = run
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| self.step_row(i, s, run.sel == Some(i), cx))
            .collect::<Vec<_>>();
        let plan = glass(&t)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .px(px(18.))
                    .h(px(44.))
                    .border_b_1()
                    .border_color(t.glass_line)
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(format!(
                                "Plan · {} step{}",
                                run.steps.len(),
                                if run.steps.len() == 1 { "" } else { "s" }
                            )),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.faint)
                            .child(format!(
                                "{done} done · {} need approval · {blocked} blocked",
                                waiting.len()
                            )),
                    ),
            )
            .children(rows)
            .when(run.steps.is_empty(), |d| {
                d.child(
                    div()
                        .px(px(18.))
                        .py(px(18.))
                        .text_size(px(12.5))
                        .text_color(t.muted)
                        .child("No plan yet. Ask on the left; read-only steps run on their own, the rest wait here for you."),
                )
            });

        // Selected step.
        let sel = run
            .sel
            .and_then(|i| run.steps.get(i).map(|s| (i, s.clone())));
        let mono_line = |n: String, text: String, col: Hsla, hi: bool| {
            div()
                .flex()
                .gap(px(14.))
                .px(px(18.))
                .py(px(3.))
                .when(hi, |d| {
                    d.bg(t.ok.opacity(0.08)).border_l_2().border_color(t.ok)
                })
                .font_family(MONO)
                .text_size(px(11.5))
                .child(div().w(px(18.)).text_color(t.faint).child(n))
                .child(div().flex_1().text_color(col).child(text))
        };
        let detail = {
            let (title, right, body) = match &sel {
                Some((i, s)) => {
                    let mut lines: Vec<AnyElement> = s
                        .cmd
                        .split(" && ")
                        .enumerate()
                        .map(|(n, l)| {
                            mono_line(
                                (n + 1).to_string(),
                                if n == 0 {
                                    l.to_string()
                                } else {
                                    format!("&& {l}")
                                },
                                t.ink,
                                !s.verdict.read_only,
                            )
                            .into_any_element()
                        })
                        .collect();
                    if let StepState::Ran { ok, out } = &s.state {
                        for l in out
                            .lines()
                            .rev()
                            .take(4)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                        {
                            lines.push(
                                mono_line(
                                    "".into(),
                                    l.to_string(),
                                    if *ok { t.muted } else { t.danger },
                                    false,
                                )
                                .into_any_element(),
                            );
                        }
                    }
                    (
                        format!("STEP {} · EXACT COMMAND", i + 1),
                        s.verdict.because.clone(),
                        lines,
                    )
                }
                None => (
                    "STEP · EXACT COMMAND".into(),
                    String::new(),
                    vec![mono_line(
                        "".into(),
                        "Pick a step to see exactly what runs.".into(),
                        t.faint,
                        false,
                    )
                    .into_any_element()],
                ),
            };
            glass(&t)
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .px(px(18.))
                        .h(px(40.))
                        .border_b_1()
                        .border_color(t.glass_line)
                        .font_family(MONO)
                        .text_size(px(10.))
                        .child(div().text_color(t.muted).child(title))
                        .child(div().flex_1())
                        .child(div().text_color(t.faint).child(right)),
                )
                .child(div().py(px(10.)).flex().flex_col().children(body))
        };
        let idle = run.last_at.elapsed().as_secs();
        let shell_lines = run
            .shell
            .iter()
            .rev()
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .flat_map(|(cmd, out, ok)| {
                let mut v = vec![div()
                    .flex()
                    .gap(px(8.))
                    .child(div().text_color(t.accent).child("$"))
                    .child(div().text_color(t.ink).child(cmd.clone()))
                    .into_any_element()];
                for (k, l) in out.lines().take(3).enumerate() {
                    v.push(
                        div()
                            .text_color(if !ok && k == 0 { t.danger } else { t.muted })
                            .child(l.to_string())
                            .into_any_element(),
                    );
                }
                v
            })
            .collect::<Vec<_>>();
        let shell = glass(&t)
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .px(px(18.))
                    .h(px(40.))
                    .border_b_1()
                    .border_color(t.glass_line)
                    .font_family(MONO)
                    .text_size(px(10.))
                    .child(div().size(px(6.)).rounded_full().bg(t.ok))
                    .child(
                        div()
                            .text_color(t.muted)
                            .child(format!("AGENT SHELL · {}@{}", user, name).to_uppercase()),
                    )
                    .child(div().flex_1())
                    .child(div().text_color(t.faint).child(if busy.is_some() {
                        "busy".to_string()
                    } else {
                        format!("idle {idle}s")
                    })),
            )
            .child(
                div()
                    .px(px(18.))
                    .py(px(12.))
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .font_family(MONO)
                    .text_size(px(11.5))
                    .children(shell_lines)
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .child(div().text_color(t.accent).child("$"))
                            .child(div().w(px(7.)).h(px(15.)).bg(t.accent)),
                    ),
            );

        let entries = self.data.audit.len();
        let broken = ac::audit_broken(&self.data.audit);
        let audit_card = glass(&t)
            .flex_1()
            .flex()
            .items_center()
            .gap(px(12.))
            .px(px(18.))
            .h(px(46.))
            .child(icon("scroll-text", 16., t.ok))
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(t.muted)
                    .child(match broken {
                        Some(i) => format!("The audit log does not check out from entry {}.", i + 1),
                        None if entries == 0 => "Every prompt, command and output goes to the audit log in your vault.".to_string(),
                        None => format!(
                            "Every prompt, command and output is in the audit log in your vault ({entries} entries, hash-chained)."
                        ),
                    }),
            );
        let esc_card = glass(&t)
            .flex_1()
            .flex()
            .items_center()
            .gap(px(12.))
            .px(px(18.))
            .h(px(46.))
            .child(icon("hand", 16., t.danger))
            .child(
                div()
                    .font_family(MONO)
                    .text_size(px(12.))
                    .text_color(t.ink)
                    .child("Esc"),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .flex_1()
                    .min_w_0()
                    .text_color(t.muted)
                    .child("kills the agent's shell at once, mid-command."),
            );

        // Footer.
        let ghost = |id: &'static str, label: String| {
            div()
                .id(id)
                .h(px(34.))
                .px(px(14.))
                .rounded(px(8.))
                .flex()
                .items_center()
                .text_size(px(12.5))
                .text_color(t.ink)
                .cursor_pointer()
                .hover(|d| d.bg(t.accent_soft))
                .child(label)
        };
        let footer_text = if busy.is_some() {
            "Working. Esc stops it at once."
        } else if waiting.len() > 1 {
            "Approve one step at a time, or all of them together."
        } else if waiting.len() == 1 {
            "This step changes the server. It runs only if you approve it."
        } else {
            "Nothing waiting. Read-only steps run on their own under your rules."
        };
        let mut footer = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .pt(px(14.))
            .border_t_1()
            .border_color(t.glass_line)
            .child(
                div()
                    .flex_1()
                    .text_size(px(12.5))
                    .text_color(t.muted)
                    .child(footer_text),
            );
        if busy.is_some() {
            footer = footer.child(
                ghost("agent-stop", "Stop".into())
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.agent_stop(cx))),
            );
        } else if let Some(&first) = waiting.first() {
            footer = footer
                .child(
                    ghost("agent-skip", format!("Skip step {}", first + 1)).on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| this.agent_skip(first, cx)),
                    ),
                )
                .child(
                    ghost("agent-approve-one", format!("Approve step {}", first + 1)).on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.agent_approve(vec![first], cx)
                        }),
                    ),
                );
            if waiting.len() > 1 {
                let label = if waiting.len() == 2 {
                    format!("Approve {} and {}", waiting[0] + 1, waiting[1] + 1)
                } else {
                    format!("Approve all {}", waiting.len())
                };
                let all = waiting.clone();
                footer = footer.child(glow_button("agent-approve-all", label, "↵").on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.agent_approve(all.clone(), cx)
                    }),
                ));
            }
        }

        div()
            .id("agent-main")
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(hero.flex_none())
            .child(plan.flex_none())
            .child(
                div()
                    .flex_none()
                    .flex()
                    .gap(px(14.))
                    .child(detail)
                    .child(shell),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .gap(px(14.))
                    .child(audit_card)
                    .child(esc_card),
            )
            .child(div().flex_1().min_h(px(8.)))
            .child(footer.flex_none())
            .into_any_element()
    }

    fn step_row(&self, i: usize, s: &Step, on: bool, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let waiting = s.state == StepState::Pending && s.verdict.gate == Gate::Ask && !s.approved;
        let (mark_col, mark): (Hsla, String) = match &s.state {
            StepState::Ran { ok: true, .. } => (t.ok, "✓".into()),
            StepState::Ran { ok: false, .. } => (t.danger, "!".into()),
            StepState::Blocked => (t.danger, "×".into()),
            StepState::Skipped => (t.faint, "–".into()),
            StepState::Running => (t.accent, "…".into()),
            StepState::Pending => (t.warn, (i + 1).to_string()),
        };
        let kind = if s.verdict.read_only {
            "read-only"
        } else {
            "changes"
        };
        let (badge, badge_col) = match &s.state {
            StepState::Ran { ok: true, .. } => (format!("{kind} · ran"), t.ok),
            StepState::Ran { ok: false, .. } => (format!("{kind} · failed"), t.danger),
            StepState::Blocked => ("blocked".into(), t.danger),
            StepState::Skipped => ("skipped".into(), t.faint),
            StepState::Running => (format!("{kind} · running"), t.accent),
            StepState::Pending if s.approved => (format!("{kind} · approved"), t.ok),
            StepState::Pending if s.verdict.gate == Gate::Auto => (format!("{kind} · auto"), t.ok),
            StepState::Pending => (format!("{kind} · ask"), t.warn),
        };
        let sub = match &s.state {
            StepState::Ran { out, .. } if s.why.is_empty() => {
                out.lines().last().unwrap_or("").to_string()
            }
            _ => s.why.clone(),
        };
        let blocked = s.state == StepState::Blocked;
        div()
            .id(("step", i))
            .relative()
            .flex()
            .items_center()
            .gap(px(16.))
            .px(px(18.))
            .py(px(12.))
            .border_b_1()
            .border_color(t.glass_line)
            .cursor_pointer()
            .when(waiting, |d| d.bg(t.warn.opacity(0.05)))
            .when(on, |d| d.bg(t.accent_soft))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(r) = this.agent.as_mut() {
                    r.sel = Some(i);
                }
                cx.notify();
            }))
            .when(waiting, |d| {
                d.child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .bottom_0()
                        .w(px(3.))
                        .bg(t.warn),
                )
            })
            .child(
                div()
                    .flex_none()
                    .size(px(26.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(mark_col.opacity(0.6))
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family(MONO)
                    .text_size(px(11.))
                    .text_color(mark_col)
                    .child(mark),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(12.5))
                            .text_color(if blocked { t.faint } else { t.ink })
                            .when(blocked, |d| d.line_through())
                            .truncate()
                            .child(s.cmd.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(t.muted)
                            .truncate()
                            .child(sub),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .h(px(24.))
                    .px(px(10.))
                    .rounded(px(6.))
                    .border_1()
                    .border_color(badge_col.opacity(0.55))
                    .bg(badge_col.opacity(0.06))
                    .flex()
                    .items_center()
                    .font_family(MONO)
                    .text_size(px(10.5))
                    .text_color(badge_col)
                    .child(badge),
            )
            .into_any_element()
    }

    fn agent_setup_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let a = self.agent_settings().clone();
        if self.agent_clis.is_none() {
            self.agent_clis = Some(
                Cli::ALL
                    .iter()
                    .map(|c| (*c, providers::detect(*c)))
                    .collect(),
            );
        }
        let clis = self.agent_clis.clone().unwrap_or_default();
        let cli_status = |c: Cli| {
            clis.iter()
                .find(|(x, _)| *x == c)
                .map(|(_, s)| s.clone())
                .unwrap_or(providers::Status::Missing)
        };
        let endpoint_now = self.fields[&FieldId::AgentEndpoint]
            .as_str()
            .trim()
            .to_string();
        let picked = PROVIDERS
            .iter()
            .position(|p| !p.endpoint.is_empty() && p.endpoint == endpoint_now)
            .or_else(|| {
                (!endpoint_now.is_empty() || self.agent_other).then_some(PROVIDERS.len() - 1)
            });

        let field = |this: &Self,
                     id: FieldId,
                     label: &'static str,
                     hint: String,
                     cx: &mut Context<Self>| {
            div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(div().text_size(px(12.)).text_color(t.ink).child(label))
                .child(
                    this.input(id, true, 13., window, cx)
                        .h(px(38.))
                        .px(px(12.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(if this.focused(id, window) {
                            t.accent.opacity(0.7)
                        } else {
                            t.glass_line
                        })
                        .bg(if dark {
                            hsla(0., 0., 0., 0.3)
                        } else {
                            hsla(0., 0., 1., 0.8)
                        })
                        .flex()
                        .items_center(),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(t.faint)
                        .whitespace_normal()
                        .child(hint),
                )
        };

        // ---- the provider cards
        let saved_key_for = |p: &Provider| !a.api_key.is_empty() && a.endpoint == p.endpoint;
        let card = |i: usize, p: &'static Provider, cx: &mut Context<Self>| {
            let on = picked == Some(i);
            let (dot, status) = match p.kind {
                PKind::Cli(c) => match cli_status(c) {
                    providers::Status::Installed {
                        signed_in: Some(true),
                        ..
                    } => (t.ok, "Signed in".to_string()),
                    providers::Status::Installed {
                        signed_in: Some(false),
                        ..
                    } => (t.warn, "Sign in needed".to_string()),
                    providers::Status::Installed {
                        signed_in: None, ..
                    } => (t.ok, "Installed".to_string()),
                    providers::Status::Missing => (t.faint, "Not installed".to_string()),
                },
                PKind::Key if saved_key_for(p) => (t.ok, "Key saved".to_string()),
                PKind::Key => (t.faint, "Needs an API key".to_string()),
                PKind::Local => (t.faint, "No key needed".to_string()),
                PKind::Other => (t.faint, "Your own URL".to_string()),
            };
            div()
                .id(p.id)
                .relative()
                .h(px(46.))
                .px(px(10.))
                .rounded(px(8.))
                .bg(if on {
                    t.accent.opacity(if dark { 0.12 } else { 0.10 })
                } else {
                    hsla(0., 0., 0., 0.)
                })
                .hover(|d| d.bg(t.accent.opacity(if dark { 0.07 } else { 0.06 })))
                .cursor_pointer()
                .flex()
                .items_center()
                .gap(px(10.))
                .when(on, |d| {
                    d.child(
                        div()
                            .absolute()
                            .left(px(0.))
                            .top(px(10.))
                            .bottom(px(10.))
                            .w(px(3.))
                            .rounded(px(2.))
                            .bg(t.accent),
                    )
                })
                .child(
                    div()
                        .size(px(28.))
                        .flex_none()
                        .rounded(px(7.))
                        .border_1()
                        .border_color(if on {
                            t.accent.opacity(0.5)
                        } else {
                            t.glass_line
                        })
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(p.icon, 14., if on { t.accent } else { t.muted }).flex_none()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .truncate()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .child(p.title),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.))
                                .text_size(px(10.5))
                                .text_color(if dot == t.faint { t.faint } else { t.muted })
                                .child(div().size(px(6.)).flex_none().rounded_full().bg(dot))
                                .child(div().truncate().child(status)),
                        ),
                )
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    let saved = this.agent_settings().clone();
                    this.agent_other = matches!(p.kind, PKind::Other);
                    if let Some(f) = this.fields.get_mut(&FieldId::AgentEndpoint) {
                        let e = if matches!(p.kind, PKind::Other)
                            && Cli::from_endpoint(&saved.endpoint).is_none()
                            && !PROVIDERS.iter().any(|q| q.endpoint == saved.endpoint)
                        {
                            saved.endpoint.clone()
                        } else {
                            p.endpoint.to_string()
                        };
                        f.text = zeroize::Zeroizing::new(e);
                    }
                    if let Some(f) = this.fields.get_mut(&FieldId::AgentModel) {
                        let m = if saved.endpoint == p.endpoint {
                            saved.model.clone()
                        } else {
                            p.model.to_string()
                        };
                        f.text = zeroize::Zeroizing::new(m);
                    }
                    this.agent_msg = None;
                    this.agent_test = None;
                    cx.notify();
                }))
        };
        let find = self.fields[&FieldId::AgentFind]
            .as_str()
            .trim()
            .to_lowercase();
        let mut list = div().flex().flex_col().gap(px(2.));
        let mut shown = 0;
        for (group, kinds) in GROUPS {
            let rows: Vec<_> = PROVIDERS
                .iter()
                .enumerate()
                .filter(|(_, p)| kinds(p.kind))
                .filter(|(_, p)| {
                    find.is_empty()
                        || p.title.to_lowercase().contains(&find)
                        || p.sub.to_lowercase().contains(&find)
                        || p.search.contains(&find)
                })
                .map(|(i, p)| card(i, p, cx))
                .collect();
            if rows.is_empty() {
                continue;
            }
            shown += rows.len();
            list = list
                .child(
                    div()
                        .px(px(10.))
                        .pt(px(10.))
                        .pb(px(4.))
                        .font_family(MONO)
                        .text_size(px(9.5))
                        .text_color(t.faint)
                        .child(group),
                )
                .children(rows);
        }
        if shown == 0 {
            list = list.child(
                div()
                    .px(px(10.))
                    .py(px(14.))
                    .text_size(px(12.))
                    .text_color(t.muted)
                    .whitespace_normal()
                    .child("Nothing matches. Other endpoint takes any OpenAI-compatible URL."),
            );
        }

        // ---- what the picked provider needs
        let key_hint = if a.api_key.is_empty() {
            "Kept only inside your encrypted vault, and sent only to this provider.".to_string()
        } else {
            "A key is saved. Leave this empty to keep it.".to_string()
        };
        let step = |n: &'static str, body: Div| {
            div()
                .flex()
                .items_start()
                .gap(px(10.))
                .child(
                    div()
                        .size(px(20.))
                        .flex_none()
                        .rounded_full()
                        .border_1()
                        .border_color(t.glass_line)
                        .flex()
                        .items_center()
                        .justify_center()
                        .font_family(MONO)
                        .text_size(px(10.5))
                        .text_color(t.muted)
                        .child(n),
                )
                .child(
                    body.text_size(px(12.5))
                        .line_height(px(20.))
                        .text_color(t.ink),
                )
        };
        let code = |s: &str| {
            div()
                .px(px(6.))
                .rounded(px(4.))
                .bg(if dark {
                    hsla(0., 0., 1., 0.06)
                } else {
                    hsla(0., 0., 0., 0.05)
                })
                .font_family(MONO)
                .text_size(px(11.5))
                .child(s.to_string())
        };
        let mut details = div().flex().flex_col().gap(px(14.));
        match picked.map(|i| &PROVIDERS[i]) {
            None => {
                details = details.child(
                    div()
                        .text_size(px(12.5))
                        .text_color(t.muted)
                        .child("Pick how the agent should think. A subscription you already pay for is usually easiest."),
                );
            }
            Some(p) => {
                details = details.child(
                    div()
                        .text_size(px(12.5))
                        .line_height(px(19.))
                        .text_color(t.muted)
                        .whitespace_normal()
                        .child(p.about),
                );
                match p.kind {
                    PKind::Cli(c) => {
                        let st = cli_status(c);
                        let found = match &st {
                            providers::Status::Installed { path, signed_in } => {
                                Some((path.clone(), *signed_in))
                            }
                            providers::Status::Missing => None,
                        };
                        let ok = matches!(found, Some((_, Some(true))));
                        details = details
                            .child(step(
                                "1",
                                div().flex().flex_wrap().items_center().gap(px(6.)).child(match &found {
                                    Some((path, _)) => div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(icon("circle-check", 13., t.ok))
                                        .child(format!("{} is installed", c.product()))
                                        .child(code(&path.to_string_lossy())),
                                    None => div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(format!("Install {} in Terminal:", c.product()))
                                        .child(code(c.install())),
                                }),
                            ))
                            .child(step(
                                "2",
                                div().flex().items_center().gap(px(6.)).child(if ok {
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(icon("circle-check", 13., t.ok))
                                        .child("Signed in with your account")
                                } else {
                                    div().child(format!("Sign in once: {}.", c.sign_in()))
                                }),
                            ))
                            .child(step(
                                "3",
                                div().child("Press Test, then Turn on the agent. Usage counts toward your plan's limits."),
                            ))
                            .child(field(
                                self,
                                FieldId::AgentModel,
                                "Model (optional)",
                                "Leave empty to use the CLI's default model.".into(),
                                cx,
                            ));
                    }
                    PKind::Key => {
                        details = details
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .text_size(px(11.))
                                    .text_color(t.faint)
                                    .child("Sends to")
                                    .child(code(p.endpoint)),
                            )
                            .child(field(
                                self,
                                FieldId::AgentModel,
                                "Model",
                                p.model_hint.into(),
                                cx,
                            ))
                            .child(field(
                                self,
                                FieldId::AgentKey,
                                "API key",
                                key_hint.clone(),
                                cx,
                            ));
                    }
                    PKind::Local => {
                        details = details
                            .child(field(
                                self,
                                FieldId::AgentEndpoint,
                                "Address",
                                "Ollama's OpenAI-compatible address. Change the port if you moved it.".into(),
                                cx,
                            ))
                            .child(field(self, FieldId::AgentModel, "Model", p.model_hint.into(), cx));
                    }
                    PKind::Other => {
                        details = details
                            .child(field(
                                self,
                                FieldId::AgentEndpoint,
                                "Endpoint",
                                "An Anthropic Messages or OpenAI-compatible chat URL. HTTPS, or http to this computer.".into(),
                                cx,
                            ))
                            .child(field(self, FieldId::AgentModel, "Model", p.model_hint.into(), cx))
                            .child(field(self, FieldId::AgentKey, "API key (if it needs one)", key_hint.clone(), cx));
                    }
                }
            }
        }

        let msg = self.agent_msg.clone();
        let test = self.agent_test.clone();
        let testing = self.agent_testing;
        let enabled = a.enabled;
        div()
            .id("agent-setup")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .h_full()
            .overflow_y_scroll()
            .pb(px(24.))
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(
                div()
                    .font_family(MONO)
                    .text_size(px(10.5))
                    .text_color(t.accent)
                    .child(if enabled { "AGENT · ON" } else { "AGENT · OFF BY DEFAULT" }),
            )
            .child(
                div()
                    .text_size(px(40.))
                    .line_height(px(46.))
                    .font_weight(FontWeight::BOLD)
                    .text_color(t.ink)
                    .child(if enabled { "Change the agent's AI" } else { "Add an agent" }),
            )
            .child(div().max_w(px(720.)).text_size(px(13.)).line_height(px(19.)).text_color(t.muted).whitespace_normal().child(
                "Connect an AI to plan fixes on your servers. Use a subscription you already pay for, an API key, or a model on this computer. It only suggests steps; every command goes past your rules, and anything that changes a server waits for your yes.",
            ))
            .child(
                glass(&t)
                    .max_w(px(920.))
                    .flex_none()
                    .flex()
                    .overflow_hidden()
                    .child(
                        div()
                            .w(px(270.))
                            .flex_none()
                            .p(px(10.))
                            .border_r_1()
                            .border_color(t.glass_line)
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(
                                self.input(FieldId::AgentFind, true, 12.5, window, cx)
                                    .flex_none()
                                    .h(px(34.))
                                    .px(px(10.))
                                    .rounded(px(8.))
                                    .border_1()
                                    .border_color(if self.focused(FieldId::AgentFind, window) {
                                        t.accent.opacity(0.7)
                                    } else {
                                        t.glass_line
                                    })
                                    .bg(if dark { hsla(0., 0., 0., 0.3) } else { hsla(0., 0., 1., 0.8) })
                                    .flex()
                                    .items_center(),
                            )
                            .child(list)
                            .child(
                                div()
                                    .id("agent-rescan")
                                    .mt(px(6.))
                                    .px(px(10.))
                                    .py(px(6.))
                                    .flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .text_size(px(11.))
                                    .text_color(t.muted)
                                    .cursor_pointer()
                                    .hover(|d| d.text_color(t.ink))
                                    .child(icon("refresh-cw", 11., t.muted))
                                    .child("Check this computer again")
                                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                        this.agent_clis = None;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .p(px(22.))
                    .flex()
                    .flex_col()
                    .gap(px(16.))
                    .child(
                        div()
                            .text_size(px(17.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(match picked {
                                Some(i) => format!("Set up {}", PROVIDERS[i].title),
                                None => "Pick a provider on the left".to_string(),
                            }),
                    )
                    .child(details)
                    .when_some(test, |d, r| {
                        let (ok, text) = match r {
                            Ok(s) => (true, s),
                            Err(e) => (false, e),
                        };
                        d.child(
                            div()
                                .flex()
                                .items_start()
                                .gap(px(8.))
                                .px(px(12.))
                                .py(px(9.))
                                .rounded(px(8.))
                                .bg(if ok { t.ok } else { t.danger }.opacity(0.08))
                                .border_1()
                                .border_color(if ok { t.ok } else { t.danger }.opacity(0.3))
                                .child(icon(if ok { "circle-check" } else { "circle-alert" }, 14., if ok { t.ok } else { t.danger }))
                                .child(div().flex_1().text_size(px(12.)).text_color(t.ink).whitespace_normal().child(text)),
                        )
                    })
                    .when_some(msg, |d, m| {
                        d.child(div().text_size(px(12.)).text_color(t.danger).whitespace_normal().child(m))
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .when(enabled, |d| {
                                d.child(
                                    crate::server::btn(&t, "agent-off", "Turn off and forget key", crate::server::Btn::Ghost)
                                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                            this.agent_turn_off(true, cx)
                                        })),
                                )
                                .child(
                                    crate::server::btn(&t, "agent-cancel", "Back to the seat", crate::server::Btn::Ghost)
                                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                            this.agent_setup = false;
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(div().flex_1())
                            .when(picked.is_some(), |d| {
                                d.child(
                                    crate::server::btn(
                                        &t,
                                        "agent-test",
                                        if testing { "Testing…" } else { "Test" },
                                        crate::server::Btn::Secondary,
                                    )
                                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.agent_run_test(cx))),
                                )
                            })
                            .child(
                                glow_button(
                                    "agent-save",
                                    if enabled { "Save" } else { "Turn on the agent" },
                                    "↵",
                                )
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.agent_save_setup(cx)
                                })),
                            ),
                    ),
                    ),
            )
            .into_any_element()
    }

    /// Ask the picked provider for one tiny answer, so problems show up here
    /// and not halfway through a task.
    fn agent_run_test(&mut self, cx: &mut Context<Self>) {
        if self.agent_testing {
            return;
        }
        let endpoint = self.fields[&FieldId::AgentEndpoint]
            .as_str()
            .trim()
            .to_string();
        let model = self.fields[&FieldId::AgentModel]
            .as_str()
            .trim()
            .to_string();
        let typed = self.fields[&FieldId::AgentKey].as_str().trim().to_string();
        let saved = self.agent_settings().clone();
        let key = if typed.is_empty() && saved.endpoint == endpoint {
            saved.api_key
        } else {
            typed
        };
        if let Err(e) = ac::check_endpoint(&endpoint) {
            self.agent_test = Some(Err(e));
            cx.notify();
            return;
        }
        let model = if model.is_empty()
            && ac::api_of(&endpoint) == ac::Api::Anthropic
            && Cli::from_endpoint(&endpoint).is_none()
        {
            "claude-opus-5-5".to_string()
        } else {
            model
        };
        if model.is_empty() && Cli::from_endpoint(&endpoint).is_none() {
            self.agent_test = Some(Err("Name the model to use first.".into()));
            cx.notify();
            return;
        }
        let who = Cli::from_endpoint(&endpoint)
            .map(|c| c.product().to_string())
            .or_else(|| {
                PROVIDERS
                    .iter()
                    .find(|p| p.endpoint == endpoint)
                    .map(|p| p.title.to_string())
            })
            .unwrap_or_else(|| "The endpoint".into());
        self.agent_testing = true;
        self.agent_test = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let started = Instant::now();
            let r = rt()
                .spawn(async move {
                    let system = "This is a connection test from Rackline. Answer only with this JSON: \
                                  {\"say\": \"ready\", \"steps\": [], \"done\": true}";
                    let msgs = [Msg { role: "user".into(), content: "Are you there?".into() }];
                    ac::ask_model(&endpoint, &model, &key, system, &msgs).await
                })
                .await;
            let secs = started.elapsed().as_secs_f32();
            let _ = this.update(cx, |this, cx| {
                this.agent_testing = false;
                this.agent_test = Some(match r {
                    Ok(Ok(reply)) if ac::parse_plan(&reply.text).is_ok() => {
                        Ok(format!("Works. {who} answered in {secs:.1} s."))
                    }
                    Ok(Ok(_)) => Ok(format!(
                        "{who} answered in {secs:.1} s, but not in the plan format. It may still work; a stronger model follows it better."
                    )),
                    Ok(Err(e)) => Err(e),
                    Err(e) => Err(e.to_string()),
                });
                cx.notify();
            });
        })
        .detach();
    }
}

/// "Claude subscription · default model", "OpenAI API · gpt-…" and so on.
fn provider_label(a: &AgentSettings) -> String {
    let who = PROVIDERS
        .iter()
        .find(|p| !p.endpoint.is_empty() && p.endpoint == a.endpoint)
        .map_or("Own endpoint", |p| p.title);
    let model = if a.model.is_empty() {
        "default model"
    } else {
        a.model.as_str()
    };
    format!("{who} · {model}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PKind {
    Cli(Cli),
    Key,
    Local,
    Other,
}

type KindFilter = fn(PKind) -> bool;

const GROUPS: [(&str, KindFilter); 3] = [
    ("USE A SUBSCRIPTION", |k| matches!(k, PKind::Cli(_))),
    ("PAY PER USE WITH AN API KEY", |k| matches!(k, PKind::Key)),
    ("YOUR OWN MODEL", |k| {
        matches!(k, PKind::Local | PKind::Other)
    }),
];

struct Provider {
    id: &'static str,
    /// Extra words the search box matches, lower case.
    search: &'static str,
    icon: &'static str,
    title: &'static str,
    sub: &'static str,
    about: &'static str,
    endpoint: &'static str,
    model: &'static str,
    model_hint: &'static str,
    kind: PKind,
}

const PROVIDERS: &[Provider] = &[
    Provider {
        id: "p-claude",
        search: "anthropic claude code pro max",
        icon: "sparkles",
        title: "Claude subscription",
        sub: "Pro or Max, through Claude Code",
        about: "Uses Claude Code, Anthropic's own command-line tool, signed in with your Claude account on this computer. Rackline never sees your login: it runs claude with its tools turned off and asks only for a plan.",
        endpoint: "cli:claude",
        model: "",
        model_hint: "",
        kind: PKind::Cli(Cli::Claude),
    },
    Provider {
        id: "p-chatgpt",
        search: "openai codex chatgpt plus pro",
        icon: "bot",
        title: "ChatGPT subscription",
        sub: "Plus, Pro or Business, through Codex CLI",
        about: "Uses Codex CLI, OpenAI's own command-line tool, signed in with your ChatGPT account on this computer. Rackline never sees your login: it runs codex in read-only mode and asks only for a plan.",
        endpoint: "cli:codex",
        model: "",
        model_hint: "",
        kind: PKind::Cli(Cli::Codex),
    },
    Provider {
        id: "p-anthropic",
        search: "claude anthropic console",
        icon: "key",
        title: "Anthropic API",
        sub: "Pay per use with an API key",
        about: "Talks to Anthropic directly with a key from console.anthropic.com. Billed by Anthropic per use, separately from a Claude subscription.",
        endpoint: "https://api.anthropic.com/v1/messages",
        model: "claude-opus-5-5",
        model_hint: "For example claude-opus-5-5 or claude-sonnet-5-5.",
        kind: PKind::Key,
    },
    Provider {
        id: "p-openai",
        search: "gpt openai platform",
        icon: "key",
        title: "OpenAI API",
        sub: "Pay per use with an API key",
        about: "Talks to OpenAI directly with a key from platform.openai.com. Billed by OpenAI per use, separately from ChatGPT.",
        endpoint: "https://api.openai.com/v1/chat/completions",
        model: "",
        model_hint: "The model name from your OpenAI dashboard.",
        kind: PKind::Key,
    },
    Provider {
        id: "p-gemini",
        search: "google gemini ai studio",
        icon: "key",
        title: "Gemini API",
        sub: "Key from Google AI Studio",
        about: "Talks to Google's Gemini API with a key from aistudio.google.com. Google AI Pro and Ultra subscriptions can't be used by other apps, so Gemini needs an API key.",
        endpoint: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        model: "",
        model_hint: "The Gemini model name from AI Studio.",
        kind: PKind::Key,
    },
    Provider {
        id: "p-openrouter",
        search: "openrouter llama mistral deepseek qwen",
        icon: "network",
        title: "OpenRouter",
        sub: "Many models with one key",
        about: "One key from openrouter.ai reaches models from many companies. Billed by OpenRouter per use.",
        endpoint: "https://openrouter.ai/api/v1/chat/completions",
        model: "",
        model_hint: "A model id from openrouter.ai/models, such as anthropic/claude-sonnet-5-5.",
        kind: PKind::Key,
    },
    Provider {
        id: "p-ollama",
        search: "ollama local llama offline lm",
        icon: "laptop",
        title: "Ollama",
        sub: "Free, runs on this computer",
        about: "Runs an open model on this computer with Ollama. Nothing leaves your machine except the commands that go to your server. Smaller models plan less reliably.",
        endpoint: "http://localhost:11434/v1/chat/completions",
        model: "",
        model_hint: "A model you have pulled with ollama pull.",
        kind: PKind::Local,
    },
    Provider {
        id: "p-other",
        search: "lm studio vllm litellm gateway azure custom",
        icon: "link-2",
        title: "Other endpoint",
        sub: "Any OpenAI-compatible URL",
        about: "Any server that speaks the OpenAI chat API or Anthropic Messages, such as LM Studio, vLLM or a company gateway.",
        endpoint: "",
        model: "",
        model_hint: "The model name your endpoint expects.",
        kind: PKind::Other,
    },
];
