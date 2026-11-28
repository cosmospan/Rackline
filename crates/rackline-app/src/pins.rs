//! Design 06: rack a new server, and set the pins (hardening) on any server.

use std::time::{Duration, Instant};

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::{Facts, Server};
use rackline_ssh::HostKeyError;

use crate::field::FieldId;
use crate::fleet::Scan;
use crate::harden::{self, Pin, PINS, UNDO_AFTER};
use crate::live::{rt, Link};
use crate::rack::{self, c, shadow};
use crate::server::{glass, glow_button};
use crate::store::{self, Change, PinnedKey};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline, Screen};

/// Adding a server: 1 connect, 2 verify identity, 3 set the pins, 4 slot in.
pub struct AddFlow {
    pub step: usize,
    /// Index of the new unit in the fleet once "Connect" was pressed.
    pub ix: Option<usize>,
    pub error: Option<String>,
}

#[derive(Clone)]
pub enum JobState {
    Running(&'static str),
    Done { ok: bool, msg: String },
}

/// A change being applied to a server.
pub struct Job {
    pub ix: usize,
    pub title: String,
    pub state: JobState,
    pub started: Instant,
}

/// The exact commands, shown before anything runs.
pub struct Preview {
    pub title: String,
    pub body: String,
    /// A one-off fix to run from the preview, on server `.0`.
    pub run: Option<(usize, harden::OneOff)>,
    /// How it runs, shown under the commands.
    pub note: &'static str,
}

/// The preview note for scripts that need root.
pub const AS_ROOT: &str =
    "Runs as root (or with sudo -n). Nothing runs until you press the button.";

pub fn now() -> String {
    jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%d %H:%M")
        .to_string()
}

impl Rackline {
    // ------------------------------------------------------------- actions

    pub fn start_add(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for id in [FieldId::AddName, FieldId::AddHost, FieldId::AddUser] {
            self.fields.get_mut(&id).expect("field").clear();
        }
        self.add = Some(AddFlow {
            step: 0,
            ix: None,
            error: None,
        });
        self.screen = Screen::Pins;
        self.fields[&FieldId::AddHost].focus.focus(window, cx);
        cx.notify();
    }

    pub fn add_server_submit(&mut self, cx: &mut Context<Self>) {
        let host_in = self.fields[&FieldId::AddHost].as_str().trim().to_string();
        let user = self.fields[&FieldId::AddUser].as_str().trim().to_string();
        let name = self.fields[&FieldId::AddName].as_str().trim().to_string();
        let Some(flow) = self.add.as_mut() else {
            return;
        };
        if host_in.is_empty() {
            flow.error = Some("Type the server's address.".into());
            cx.notify();
            return;
        }
        let (host, port) = match host_in.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => {
                (h.to_string(), p.parse().unwrap_or(22))
            }
            _ => (host_in.clone(), 22),
        };
        let bad = |s: &str| s.chars().any(|c| c.is_whitespace() || c.is_control());
        if bad(&host) || bad(&user) {
            flow.error = Some("Addresses and user names have no spaces.".into());
            cx.notify();
            return;
        }
        let mut s = Server::new(if name.is_empty() { host.clone() } else { name }, host);
        s.port = port;
        s.user = if user.is_empty() { "root".into() } else { user };
        s.identity_file = default_identity();
        flow.error = None;
        // Replace an earlier attempt that never made it into the rack.
        if let Some(old) = flow.ix.take() {
            self.drop_unit(old);
        }
        self.fleet.push(crate::fleet::pending(s));
        let ix = self.fleet.len() - 1;
        if let Some(flow) = self.add.as_mut() {
            flow.ix = Some(ix);
            flow.step = 1;
        }
        self.selected = ix;
        self.ensure_live(ix, cx);
        cx.notify();
    }

    /// Remove the last unit (only used for a new server that was not slotted in).
    fn drop_unit(&mut self, ix: usize) {
        if ix + 1 == self.fleet.len() {
            self.fleet.pop();
            if let Some(l) = self.live.remove(&ix) {
                if let Some(c) = l.conn {
                    rt().spawn(async move { c.close().await });
                }
            }
        }
    }

    pub fn cancel_add(&mut self, cx: &mut Context<Self>) {
        if let Some(ix) = self.add.take().and_then(|f| f.ix) {
            self.drop_unit(ix);
        }
        self.selected = 0;
        self.screen = Screen::Rack;
        cx.notify();
    }

    /// Pin the key a server presented, after you compared the fingerprint.
    pub fn trust_key(&mut self, ix: usize, cx: &mut Context<Self>) {
        let Some(hk) = self.live.get(&ix).and_then(|l| l.host_key.clone()) else {
            return;
        };
        let (key, fingerprint) = match hk {
            HostKeyError::Unknown {
                key, fingerprint, ..
            }
            | HostKeyError::Changed {
                key, fingerprint, ..
            } => (key, fingerprint),
            HostKeyError::Revoked { .. } => return,
        };
        let s = &self.fleet[ix].server;
        let (s_host, s_port) = (s.host.clone(), s.port);
        let host = if s.port == 22 {
            s.host.clone()
        } else {
            format!("[{}]:{}", s.host, s.port)
        };
        self.data.pins.retain(|p| p.host != host);
        self.data.pins.push(PinnedKey {
            host,
            key,
            fingerprint,
            added: now(),
        });
        self.save_vault();
        // Every server at that address now has the key you checked.
        let addr = (s_host, s_port);
        for i in 0..self.fleet.len() {
            let o = &self.fleet[i].server;
            if i == ix || (o.host.as_str(), o.port) == (addr.0.as_str(), addr.1) {
                self.reconnect(i, cx);
            }
        }
        cx.notify();
    }

    /// Put the new server in the rack and save it.
    pub fn slot_in(&mut self, cx: &mut Context<Self>) {
        if let Some(flow) = self.add.take() {
            if let Some(ix) = flow.ix {
                self.selected = ix;
            }
        }
        self.save_vault();
        self.screen = Screen::Rack;
        cx.notify();
    }

    fn pins_for(&self, ix: usize) -> Vec<Pin> {
        let f = &self.fleet[ix].facts;
        PINS.iter()
            .copied()
            .filter(|p| self.pin_sel.contains(p))
            .filter(|p| p.is_set(f) == Some(false))
            .filter(|p| harden::unsupported(*p, f).is_none())
            .collect()
    }

    pub fn preview_pins(&mut self, cx: &mut Context<Self>) {
        let ix = self.selected;
        let pins = self.pins_for(ix);
        let u = &self.fleet[ix];
        self.preview = Some(Preview {
            title: format!("What \"Lock it in\" runs on {}", u.server.name),
            body: harden::script(&pins, &u.server, &u.facts),
            run: None,
            note: AS_ROOT,
        });
        cx.notify();
    }

    /// Apply the chosen pins with the safety net described in `harden`.
    pub fn lock_it_in(&mut self, cx: &mut Context<Self>) {
        let ix = self.selected;
        if self
            .job
            .as_ref()
            .is_some_and(|j| matches!(j.state, JobState::Running(_)))
        {
            return;
        }
        let pins = self.pins_for(ix);
        if pins.is_empty() {
            return;
        }
        let u = &self.fleet[ix];
        if u.is_demo() {
            self.job = Some(Job {
                ix,
                title: "Set the pins".into(),
                state: JobState::Done {
                    ok: false,
                    msg: "This is demo data. Rack a real server to set its pins.".into(),
                },
                started: Instant::now(),
            });
            cx.notify();
            return;
        }
        let Some(conn) = self.live.get(&ix).and_then(|l| l.conn.clone()) else {
            self.toast = Some("Not connected to this server yet.".into());
            cx.notify();
            return;
        };
        let server = u.server.clone();
        let facts = u.facts.clone();
        let script = harden::script(&pins, &server, &facts);
        let cmd = harden::as_root(&script, &server.user);
        let new_user = (pins.contains(&Pin::NoRoot) && server.user == "root")
            .then(|| harden::ADMIN_USER.to_string());
        let known = self.trusted_keys();
        let what = pins
            .iter()
            .map(|p| p.short())
            .collect::<Vec<_>>()
            .join(", ");
        self.job = Some(Job {
            ix,
            title: format!(
                "Setting {} pin{} on {}",
                pins.len(),
                if pins.len() == 1 { "" } else { "s" },
                server.name
            ),
            state: JobState::Running("Backing up and applying"),
            started: Instant::now(),
        });
        let ep = self.epoch;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let set = |this: &gpui_kit::WeakEntity<Rackline>,
                       cx: &mut gpui_kit::AsyncApp,
                       st: JobState| {
                let _ = this.update(cx, |this, cx| {
                    if let Some(j) = this.job.as_mut() {
                        j.state = st;
                    }
                    cx.notify();
                });
            };
            let c = conn.clone();
            let res = rt()
                .spawn(async move { c.exec(&cmd, Duration::from_secs(600)).await })
                .await;
            let out = match res {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => {
                    return set(
                        &this,
                        cx,
                        JobState::Done {
                            ok: false,
                            msg: format!("Could not run the change: {e}"),
                        },
                    )
                }
                Err(e) => {
                    return set(
                        &this,
                        cx,
                        JobState::Done {
                            ok: false,
                            msg: e.to_string(),
                        },
                    )
                }
            };
            let backup = harden::value(&out.stdout, "backup").map(str::to_string);
            let undo = harden::value(&out.stdout, "undo").map(str::to_string);
            if harden::value(&out.stdout, "applied") != Some("1") {
                // Put things back now rather than waiting for the timer.
                if let Some(b) = &backup {
                    let undo_cmd = harden::as_root(&harden::undo_script(b), &server.user);
                    let c = conn.clone();
                    let _ = rt()
                        .spawn(async move { c.exec(&undo_cmd, Duration::from_secs(60)).await })
                        .await;
                }
                let why = out.stderr.lines().last().unwrap_or("").trim().to_string();
                let msg = if why.contains("password is required") || why.contains("a terminal is required") {
                    format!("{} needs a password for sudo. Run it from the terminal, or log in as an admin that can sudo without one.", server.user)
                } else if why.is_empty() {
                    "The change stopped part way, so it was undone. Nothing was left half-set.".into()
                } else {
                    format!("The change stopped and was undone: {why}")
                };
                return set(&this, cx, JobState::Done { ok: false, msg });
            }

            // A fresh session, with the new settings, must get in.
            set(&this, cx, JobState::Running("Checking a second session still gets in"));
            let mut s2 = server.clone();
            if let Some(u) = &new_user {
                s2.user = u.clone();
            }
            let s2c = s2.clone();
            let check = rt()
                .spawn(async move {
                    // sshd can refuse for a moment while it reloads, so try a
                    // few times before calling it a lockout.
                    let mut tries = 0;
                    loop {
                        tries += 1;
                        let c2 = match rackline_ssh::connect(&s2c, known.clone()).await {
                            Ok(c2) => c2,
                            Err(e) if tries >= 4 => return Err(e),
                            Err(_) => {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                continue;
                            }
                        };
                        let r = c2.exec("echo ok", Duration::from_secs(15)).await;
                        return Ok::<_, rackline_ssh::SshError>((c2, r));
                    }
                })
                .await;
            let (c2, why) = match check {
                Ok(Ok((c2, Ok(r)))) if r.stdout.trim() == "ok" => (Some(c2), None),
                Ok(Ok((_, Ok(r)))) => (None, Some(r.stderr.trim().to_string())),
                Ok(Ok((_, Err(e)))) | Ok(Err(e)) => (None, Some(e.to_string())),
                Err(e) => (None, Some(e.to_string())),
            };
            if let Some(why) = why {
                // Undo now over the session that is still open; the server's
                // own timer is the backstop if this one is gone too.
                let undone = match &backup {
                    Some(b) => {
                        let undo_cmd = harden::as_root(&harden::undo_script(b), &server.user);
                        let c = conn.clone();
                        matches!(
                            rt().spawn(async move { c.exec(&undo_cmd, Duration::from_secs(60)).await }).await,
                            Ok(Ok(ref o)) if harden::value(&o.stdout, "undone") == Some("1")
                        )
                    }
                    None => false,
                };
                let msg = if undone {
                    format!("A second session could not get in ({why}), so the change was undone.")
                } else {
                    format!("A second session could not get in ({why}). The server undoes the change by itself within {UNDO_AFTER} s.")
                };
                return set(&this, cx, JobState::Done { ok: false, msg });
            }
            // It works: cancel the automatic undo.
            if let (Some(c2), Some(u)) = (c2, undo.as_deref().and_then(harden::keep_script)) {
                let keep = harden::as_root(&u, &s2.user);
                let _ = rt()
                    .spawn(async move {
                        let r = c2.exec(&keep, Duration::from_secs(30)).await;
                        c2.close().await;
                        r
                    })
                    .await;
            }
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                if let Some(u) = this.fleet.get_mut(ix) {
                    u.server.user = s2.user.clone();
                }
                if let Some(b) = backup {
                    this.data.changes.push(Change {
                        server: s2.name.clone(),
                        when: now(),
                        what: format!("Set the pins: {what}"),
                        backup: b,
                    });
                }
                this.save_vault();
                if let Some(j) = this.job.as_mut() {
                    j.state = JobState::Done {
                        ok: true,
                        msg: if new_user.is_some() {
                            format!("A second session got in as {}. Rackline logs in as that user now.", harden::ADMIN_USER)
                        } else {
                            "A second session got in, so the automatic undo was cancelled.".into()
                        },
                    };
                }
                this.pin_sel.clear();
                this.reconnect(ix, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Run a one-off fix (updates, cert renewal, restart) on server `ix`.
    pub fn run_one_off(&mut self, ix: usize, fix: harden::OneOff, cx: &mut Context<Self>) {
        let u = &self.fleet[ix];
        if u.is_demo() {
            self.toast = Some("Demo data: rack a real server to run fixes.".into());
            cx.notify();
            return;
        }
        let Some(conn) = self.live.get(&ix).and_then(|l| l.conn.clone()) else {
            self.toast = Some(format!("Not connected to {}.", u.server.name));
            cx.notify();
            return;
        };
        let cmd = harden::as_root(&fix.script, &u.server.user);
        let name = u.server.name.clone();
        self.job = Some(Job {
            ix,
            title: format!("{} on {name}", fix.title),
            state: JobState::Running("Running"),
            started: Instant::now(),
        });
        self.preview = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = rt()
                .spawn(async move { conn.exec(&cmd, Duration::from_secs(900)).await })
                .await;
            let _ = this.update(cx, |this, cx| {
                let (ok, msg) = match res {
                    Ok(Ok(o)) if harden::value(&o.stdout, "applied") == Some("1") => (
                        true,
                        if harden::value(&o.stdout, "reboot").is_some() {
                            "Done. The server asks for a reboot when convenient.".to_string()
                        } else {
                            "Done.".to_string()
                        },
                    ),
                    Ok(Ok(o)) => (
                        false,
                        o.stderr
                            .lines()
                            .last()
                            .unwrap_or("It did not finish.")
                            .to_string(),
                    ),
                    Ok(Err(e)) => (false, e.to_string()),
                    Err(e) => (false, e.to_string()),
                };
                if let Some(j) = this.job.as_mut() {
                    j.state = JobState::Done { ok, msg };
                }
                if ok {
                    if let Some(l) = this.live.get_mut(&ix) {
                        l.log(format!("{} · done", fix.title));
                    }
                    this.reconnect(ix, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    // -------------------------------------------------------------- screen

    pub fn pins_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        // Follow the add flow along as the connection comes up.
        if let Some(flow) = self.add.as_mut() {
            if let Some(ix) = flow.ix {
                let link = self.live.get(&ix).map(|l| l.link.clone());
                let hk = self.live.get(&ix).and_then(|l| l.host_key.clone());
                let scanned = self.fleet.get(ix).is_some_and(|u| u.scan == Scan::Done);
                match (link, hk) {
                    (Some(Link::Failed(_)), Some(_)) => flow.step = 1,
                    (Some(Link::Failed(e)), None) if flow.step < 2 => {
                        flow.error = Some(e);
                        flow.step = 0;
                    }
                    (Some(Link::Up), _) if scanned && flow.step < 2 => flow.step = 2,
                    _ => {}
                }
            }
        }
        let step = self.add.as_ref().map(|f| f.step);
        let body: AnyElement = match step {
            Some(0) => self.add_connect(window, cx),
            Some(1) => self.add_verify(cx),
            _ => self.pins_body(cx),
        };
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(self.pins_stepper(step.unwrap_or(2), cx))
            .child(div().flex_1().min_h_0().flex().flex_col().child(body))
            .children(self.preview_modal(cx))
            .into_any_element()
    }

    fn pins_stepper(&self, step: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let adding = self.add.is_some();
        let labels: [&str; 4] = if adding {
            [
                "Connect",
                "Verify identity",
                "Set the pins",
                "Slot into rack",
            ]
        } else {
            [
                "Connected",
                "Identity verified",
                "Set the pins",
                "Back to rack",
            ]
        };
        let mut row = div().flex().items_center().gap(px(12.));
        for (i, l) in labels.iter().enumerate() {
            let done = i < step;
            let on = i == step;
            if i > 0 {
                row = row.child(div().w(px(48.)).h(px(2.)).rounded(px(1.)).bg(if done {
                    t.ok.opacity(0.6)
                } else if on {
                    t.accent.opacity(0.7)
                } else {
                    t.glass_line
                }));
            }
            row = row.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .size(px(24.))
                            .rounded_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .map(|d| {
                                if on {
                                    d.bg(linear_gradient(
                                        180.,
                                        linear_color_stop(c(0xFFC24D), 0.),
                                        linear_color_stop(c(0xFF8A3D), 1.),
                                    ))
                                    .text_color(c(0x1A1204))
                                    .shadow(vec![shadow(
                                        c(0xFF8A3D).opacity(0.6),
                                        0.,
                                        14.,
                                        -2.,
                                        false,
                                    )])
                                    .child(format!("{}", i + 1))
                                } else if done {
                                    d.border_1()
                                        .border_color(t.ok.opacity(0.5))
                                        .bg(t.ok.opacity(0.08))
                                        .child(icon("check", 11., t.ok))
                                } else {
                                    d.border_1()
                                        .border_color(t.glass_line)
                                        .text_color(t.faint)
                                        .child(format!("{}", i + 1))
                                }
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(if on {
                                t.ink
                            } else if done {
                                t.muted
                            } else {
                                t.faint
                            })
                            .child(l.to_string()),
                    ),
            );
        }
        let ix = self
            .add
            .as_ref()
            .and_then(|f| f.ix)
            .unwrap_or(self.selected);
        let who = self.fleet.get(ix).map(|u| {
            let mut s = format!("{}@{}", u.server.user, u.server.host);
            if let Some(os) = &u.facts.os {
                s.push_str(" · ");
                s.push_str(os.split(" LTS").next().unwrap_or(os));
            }
            if let Some(l) = &u.server.label {
                s.push_str(" · ");
                s.push_str(l);
            }
            s
        });
        div()
            .h(px(60.))
            .flex_none()
            .mx(px(-26.))
            .mt(px(-22.))
            .px(px(32.))
            .border_b_1()
            .border_color(t.glass_line)
            .flex()
            .items_center()
            .gap(px(28.))
            .child(
                div()
                    .text_size(px(14.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.ink)
                    .child(if adding {
                        "Rack a new server".to_string()
                    } else {
                        format!(
                            "Harden {}",
                            self.fleet.get(ix).map_or("", |u| u.server.name.as_str())
                        )
                    }),
            )
            .child(row)
            .child(div().flex_1())
            .children(who.filter(|_| step >= 1).map(|w| {
                div()
                    .font_family(MONO)
                    .text_size(px(11.))
                    .text_color(t.muted)
                    .child(w)
            }))
            .child(
                div()
                    .id("pins-close")
                    .size(px(26.))
                    .rounded(px(6.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(|d| d.bg(hsla(0., 0., 1., 0.05)))
                    .child(icon("x", 14., t.muted))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        if this.add.is_some() {
                            this.cancel_add(cx)
                        } else {
                            this.screen = Screen::Rack;
                            cx.notify();
                        }
                    })),
            )
    }

    fn add_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let err = self.add.as_ref().and_then(|f| f.error.clone());
        let field = |this: &Self,
                     id: FieldId,
                     label: &'static str,
                     window: &Window,
                     cx: &mut Context<Self>| {
            let focused = this.focused(id, window);
            div()
                .flex()
                .flex_col()
                .gap(px(7.))
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.muted)
                        .child(label),
                )
                .child(
                    div()
                        .h(px(38.))
                        .px(px(12.))
                        .rounded(px(8.))
                        .bg(if dark { c(0x0A0B0C) } else { c(0xFFFFFF) })
                        .border_1()
                        .border_color(if focused { t.accent } else { t.glass_line })
                        .flex()
                        .items_center()
                        .child(
                            this.input(id, true, 13., window, cx)
                                .flex_1()
                                .h_full()
                                .flex()
                                .items_center(),
                        ),
                )
        };
        let host = field(
            self,
            FieldId::AddHost,
            "Address (host or host:port)",
            window,
            cx,
        );
        let user = field(self, FieldId::AddUser, "User", window, cx);
        let name = field(self, FieldId::AddName, "Name in the rack", window, cx);
        let key = default_identity()
            .map(|k| format!("Signs in with ssh-agent, then {}.", store::key_name(&k)))
            .unwrap_or_else(|| "Signs in with your ssh-agent.".into());
        div()
            .pt(px(36.))
            .flex()
            .gap(px(40.))
            .child(
                div()
                    .w(px(480.))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(div().text_size(px(40.)).font_weight(FontWeight::SEMIBOLD).text_color(t.ink).child("Connect."))
                    .child(div().text_size(px(13.5)).text_color(t.muted).child(
                        "Rackline signs in with your key, checks the host key, and reads the server. It installs nothing.",
                    ))
                    .child(
                        glass(&t)
                            .mt(px(18.))
                            .p(px(20.))
                            .flex()
                            .flex_col()
                            .gap(px(14.))
                            .child(host)
                            .child(div().flex().gap(px(12.)).child(div().flex_1().child(user)).child(div().flex_1().child(name)))
                            .child(div().flex().items_center().gap(px(8.)).text_size(px(11.5)).text_color(t.faint).child(icon("key-round", 12., t.faint)).child(key))
                            .children(err.map(|e| div().text_size(px(12.)).text_color(t.danger).child(e)))
                            .child(
                                div().flex().justify_end().child(
                                    glow_button("add-connect", "Connect", "↵")
                                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.add_server_submit(cx))),
                                ),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .pt(px(72.))
                    .flex()
                    .flex_col()
                    .gap(px(16.))
                    .child(note(&t, "fingerprint", "Strict host keys", "An unknown key is shown to you to compare. A changed one is refused."))
                    .child(note(&t, "server-off", "Agentless", "Checks are read-only shell commands over SSH."))
                    .child(note(&t, "lock", "Saved in the vault", "Only after you slot it into the rack.")),
            )
            .into_any_element()
    }

    fn add_verify(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let ix = self
            .add
            .as_ref()
            .and_then(|f| f.ix)
            .unwrap_or(self.selected);
        let hk = self.live.get(&ix).and_then(|l| l.host_key.clone());
        let link = self.live.get(&ix).map(|l| l.link.clone());
        let (head, body, fp, trusted, changed) = match &hk {
            Some(HostKeyError::Unknown { fingerprint, .. }) => (
                "Is this really your server?",
                "This is the first time Rackline sees it. Compare the fingerprint with the one in your provider's console before you trust it.",
                fingerprint.clone(),
                None,
                false,
            ),
            Some(HostKeyError::Changed {
                fingerprint,
                trusted,
                ..
            }) => (
                "Its identity changed.",
                "Normal after a rebuild, but also exactly what an intercept looks like. Only trust it if your provider console shows the new key.",
                fingerprint.clone(),
                Some(trusted.clone()),
                true,
            ),
            _ => (
                "Checking its identity…",
                match link {
                    Some(Link::Up) => "Signed in. Reading the server, read-only.",
                    _ => "Connecting over SSH.",
                },
                String::new(),
                None,
                false,
            ),
        };
        let key_box = |label: String, v: String, good: bool| {
            div()
                .flex_1()
                .p(px(14.))
                .rounded(px(10.))
                .border_1()
                .border_color(if good {
                    t.ok.opacity(0.35)
                } else {
                    t.danger.opacity(0.4)
                })
                .bg(if good {
                    t.ok.opacity(0.05)
                } else {
                    t.danger.opacity(0.05)
                })
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(9.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(if good { t.ok } else { t.danger })
                        .child(label),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(12.))
                        .text_color(if good { t.ok } else { t.danger })
                        .child(v),
                )
        };
        div()
            .pt(px(36.))
            .w(px(720.))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(40.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.ink)
                    .child(head),
            )
            .child(div().text_size(px(13.5)).text_color(t.muted).child(body))
            .when(!fp.is_empty(), |d| {
                d.child(
                    div()
                        .mt(px(18.))
                        .flex()
                        .items_center()
                        .gap(px(14.))
                        .children(trusted.map(|tr| key_box("TRUSTED BEFORE".into(), tr, true)))
                        .when(changed, |d| d.child(icon("arrow-right", 18., t.danger)))
                        .child(key_box("PRESENTED NOW".into(), fp.clone(), !changed)),
                )
                .child(
                    div()
                        .mt(px(18.))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex_1()
                                .font_family(MONO)
                                .text_size(px(11.))
                                .text_color(t.faint)
                                .child("verify from your provider console"),
                        )
                        .child(
                            div()
                                .id("verify-cancel")
                                .px(px(12.))
                                .h(px(34.))
                                .flex()
                                .items_center()
                                .text_size(px(12.5))
                                .text_color(t.ink)
                                .cursor_pointer()
                                .child("Cancel")
                                .on_click(
                                    cx.listener(|this, _: &ClickEvent, _, cx| this.cancel_add(cx)),
                                ),
                        )
                        .child(
                            glow_button("verify-trust", "It matches, trust it", "↵").on_click(
                                cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.trust_key(ix, cx)
                                }),
                            ),
                        ),
                )
            })
            .into_any_element()
    }

    fn pins_body(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let ix = self
            .add
            .as_ref()
            .and_then(|f| f.ix)
            .unwrap_or(self.selected);
        let Some(u) = self.fleet.get(ix) else {
            return div().into_any_element();
        };
        let f = u.facts.clone();
        let s = u.server.clone();
        let scanned = matches!(u.scan, Scan::Done | Scan::Demo);
        // Default selection: every pin that is not set yet.
        if self.pin_for != Some(ix) {
            self.pin_for = Some(ix);
            self.pin_sel = PINS
                .iter()
                .copied()
                .filter(|p| p.is_set(&f) == Some(false) && harden::unsupported(*p, &f).is_none())
                .collect();
        }
        let chosen = self.pins_for(ix);
        let set_now: Vec<Pin> = PINS
            .iter()
            .copied()
            .filter(|p| p.is_set(&f) == Some(true))
            .collect();
        let mut all = set_now.clone();
        all.extend(chosen.iter().copied());
        let (now_score, after) = harden::score_with(&f, &chosen);
        let lined = PINS.iter().filter(|p| all.contains(p)).count();
        let lines = harden::script(&chosen, &s, &f)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        let adding = self.add.is_some();

        let row = |p: Pin| {
            let state = p.is_set(&f);
            let unsupported = harden::unsupported(p, &f);
            let on = self.pin_sel.contains(&p) && state == Some(false) && unsupported.is_none();
            let already = state == Some(true);
            let pts = harden::points(p, &f);
            div()
                .id(SharedString::from(format!("pin-{p:?}")))
                .h(px(60.))
                .px(px(16.))
                .rounded(px(12.))
                .border_1()
                .border_color(if on {
                    c(0xFFB224).opacity(0.38)
                } else {
                    t.glass_line
                })
                .bg(if on {
                    c(0xFFB224).opacity(0.035)
                } else {
                    hsla(0., 0., 1., 0.012)
                })
                .flex()
                .items_center()
                .gap(px(14.))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if state == Some(false) && unsupported.is_none() && !this.pin_sel.remove(&p) {
                        this.pin_sel.insert(p);
                    }
                    cx.notify();
                }))
                .child(toggle(&t, on || already, already))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .child(p.title()),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(t.muted)
                                .child(p.detail(&s, &f)),
                        ),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(11.))
                        .text_color(if already {
                            t.ok
                        } else if unsupported.is_some() || state.is_none() {
                            t.faint
                        } else {
                            t.accent
                        })
                        .child(if already {
                            "already set".to_string()
                        } else if let Some(why) = unsupported {
                            why.to_string()
                        } else if state.is_none() {
                            "not checked yet".to_string()
                        } else {
                            format!("+{pts}")
                        }),
                )
        };

        let bots = match f.failed_logins_24h {
            Some(n) if n > 0 => (
                format!("{} failed SSH logins in the last 24 h", group_digits(n)),
                "With these pins set, none of their guesses can work.".to_string(),
            ),
            _ => (
                "Bots try SSH on every public IP, all day".to_string(),
                "With these pins set, none of their guesses can work.".to_string(),
            ),
        };

        let job = self
            .job
            .as_ref()
            .filter(|j| j.ix == ix)
            .map(|j| (j.state.clone(), j.started));
        let safety = {
            let (title, sub, col, frac): (String, String, Hsla, f32) = match &job {
                Some((JobState::Running(what), at)) => {
                    let left = UNDO_AFTER.saturating_sub(at.elapsed().as_secs() as u32);
                    (
                        what.to_string(),
                        format!("auto-undo armed · {left} s · backups in /var/backups/rackline"),
                        t.accent,
                        left as f32 / UNDO_AFTER as f32,
                    )
                }
                Some((JobState::Done { ok: true, msg }, _)) => {
                    ("Locked in".into(), msg.clone(), t.ok, 1.)
                }
                Some((JobState::Done { ok: false, msg }, _)) => {
                    ("Not changed".into(), msg.clone(), t.danger, 0.)
                }
                None => (
                    "Can't lock you out".into(),
                    format!("2nd session checks · auto-undo in {UNDO_AFTER} s · backed up first"),
                    t.ok,
                    1.,
                ),
            };
            // A finished job's message wraps so the reason is never cut off.
            let wrap = matches!(job, Some((JobState::Done { .. }, _)));
            div()
                .flex_1()
                .min_w_0()
                .min_h(px(52.))
                .py(px(8.))
                .px(px(12.))
                .rounded(px(12.))
                .border_1()
                .border_color(col.opacity(0.3))
                .bg(col.opacity(0.04))
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .relative()
                        .size(px(34.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(div().absolute().inset_0().child(
                            crate::server::ring(frac, col, col, col.opacity(0.15), 2.5).size_full(),
                        ))
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(9.5))
                                .text_color(col)
                                .child(format!("{UNDO_AFTER}s")),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .child(title),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.muted)
                                .when(!wrap, |d| d.overflow_hidden().whitespace_nowrap())
                                .child(sub),
                        ),
                )
        };
        let refresh = matches!(job, Some((JobState::Running(_), _)));

        let files: Vec<(&str, bool)> =
            chosen
                .iter()
                .flat_map(|p| p.files().iter().copied())
                .fold(Vec::new(), |mut v, x| {
                    if !v.contains(&x) {
                        v.push(x);
                    }
                    v
                });
        let has_hw = store::local_keys().iter().any(|k| k.hardware);

        let left =
            div()
                .w(px(488.))
                .flex_none()
                .flex()
                .flex_col()
                .gap(px(16.))
                .child(
                    glass(&t)
                        .p(px(18.))
                        .border_color(c(0xFFB224).opacity(0.22))
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .child(
                            div()
                                .flex()
                                .items_start()
                                .child(
                                    div()
                                        .flex_1()
                                        .flex()
                                        .flex_col()
                                        .gap(px(5.))
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(t.muted)
                                                .child("LOCK STRENGTH"),
                                        )
                                        .child(div().text_size(px(13.)).text_color(t.ink).child(
                                            format!("{} of 6 pins on the shear line", lined.min(6)),
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(10.))
                                        .child(
                                            div()
                                                .text_size(px(22.))
                                                .text_color(rack::sev_color(
                                                    &t,
                                                    if now_score < 60 {
                                                        rackline_core::Severity::Critical
                                                    } else {
                                                        rackline_core::Severity::Warning
                                                    },
                                                ))
                                                .child(format!("{now_score}")),
                                        )
                                        .child(icon("arrow-right", 16., t.muted))
                                        .child(
                                            div()
                                                .text_size(px(38.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(t.ok)
                                                .child(format!("{after}")),
                                        ),
                                ),
                        )
                        .child(div().flex().gap(px(6.)).children((0..6).map(|i| {
                            div()
                                .flex_1()
                                .h(px(5.))
                                .rounded(px(3.))
                                .bg(if i < lined.min(6) {
                                    linear_gradient(
                                        90.,
                                        linear_color_stop(c(0xFFC24D), 0.),
                                        linear_color_stop(c(0xFFA21F), 1.),
                                    )
                                } else {
                                    t.glass_line.into()
                                })
                        })))
                        .child(lock_art(&f, &all, has_hw, t)),
                )
                .child(
                    glass(&t)
                        .p(px(16.))
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .child(
                            div()
                                .flex()
                                .child(
                                    div()
                                        .flex_1()
                                        .text_size(px(10.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.muted)
                                        .child("FILES THIS TOUCHES"),
                                )
                                .child(
                                    div()
                                        .font_family(MONO)
                                        .text_size(px(10.))
                                        .text_color(t.faint)
                                        .child("backed up first"),
                                ),
                        )
                        .children(files.iter().map(|(path, new)| {
                            div()
                                .flex()
                                .items_center()
                                .gap(px(9.))
                                .child(icon(
                                    if *new { "file-plus-2" } else { "file-pen" },
                                    13.,
                                    if *new { t.ok } else { t.accent },
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .font_family(MONO)
                                        .text_size(px(12.))
                                        .text_color(t.ink)
                                        .child(path.to_string()),
                                )
                                .child(
                                    div()
                                        .font_family(MONO)
                                        .text_size(px(11.))
                                        .text_color(if *new { t.ok } else { t.muted })
                                        .child(if *new { "new" } else { "edited" }),
                                )
                        }))
                        .when(files.is_empty(), |d| {
                            d.child(div().text_size(px(12.)).text_color(t.faint).child(
                                if scanned {
                                    "Nothing to change: every pin you picked is already set."
                                } else {
                                    "Waiting for the read-only scan."
                                },
                            ))
                        }),
                )
                .child(
                    div()
                        .h(px(60.))
                        .px(px(14.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(t.danger.opacity(0.3))
                        .bg(t.danger.opacity(0.05))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .child(
                            div()
                                .size(px(32.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(t.danger.opacity(0.4))
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(icon("bot", 15., t.danger)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(t.ink)
                                        .child(bots.0),
                                )
                                .child(
                                    div()
                                        .font_family(MONO)
                                        .text_size(px(10.5))
                                        .text_color(t.muted)
                                        .child(bots.1),
                                ),
                        ),
                );

        let lock_label: &'static str = if adding && chosen.is_empty() {
            "Slot into rack"
        } else {
            "Lock it in"
        };
        let right = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .child(div().text_size(px(46.)).line_height(px(50.)).font_weight(FontWeight::SEMIBOLD).text_color(t.ink).child("Set the pins."))
            .child(
                div()
                    .mt(px(10.))
                    .text_size(px(13.))
                    .text_color(t.muted)
                    .child(format!(
                        "Each fix sets one pin on the shear line. When they all line up, only {} turns this server. Every change is backed up first and can be undone.",
                        if has_hw { "your hardware key" } else { "your key" }
                    )),
            )
            .child(div().mt(px(18.)).flex().flex_col().gap(px(14.)).children(PINS.iter().map(|p| row(*p))))
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(18.))
                    .child(safety)
                    .child(
                        div()
                            .id("view-cmds")
                            .text_size(px(13.))
                            .text_color(t.ink)
                            .cursor_pointer()
                            .hover(|d| d.text_color(t.accent))
                            .child(format!("View {lines} commands"))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.preview_pins(cx))),
                    )
                    .child(glow_button("lock-it-in", lock_label, "⌘↵").on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if this.add.is_some() && this.pins_for(this.selected).is_empty() {
                            this.slot_in(cx)
                        } else {
                            this.lock_it_in(cx)
                        }
                    })))
                    .when(adding, |d| {
                        d.child(
                            div()
                                .id("slot-in")
                                .text_size(px(12.5))
                                .text_color(t.muted)
                                .cursor_pointer()
                                .child("Slot in without")
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.slot_in(cx))),
                        )
                    }),
            );

        if refresh {
            window_refresh(cx);
        }
        div()
            .flex_1()
            .min_h_0()
            .pt(px(24.))
            .flex()
            .gap(px(32.))
            .child(left)
            .child(right)
            .into_any_element()
    }

    pub fn preview_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let t = self.theme;
        let p = self.preview.as_ref()?;
        Some(
            div()
                .absolute()
                .inset_0()
                .bg(hsla(0., 0., 0., 0.55))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    glass(&t)
                        .bg(if t.mode == Mode::Dark {
                            c(0x0E1113)
                        } else {
                            c(0xFFFFFF)
                        })
                        .w(px(760.))
                        .max_h(px(600.))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .h(px(48.))
                                .px(px(16.))
                                .flex()
                                .items_center()
                                .border_b_1()
                                .border_color(t.glass_line)
                                .child(
                                    div()
                                        .flex_1()
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(t.ink)
                                        .child(p.title.clone()),
                                )
                                .child(
                                    div()
                                        .id("preview-close")
                                        .size(px(26.))
                                        .rounded(px(6.))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .cursor_pointer()
                                        .child(icon("x", 14., t.muted))
                                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                            this.preview = None;
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .id("preview-body")
                                .flex_1()
                                .overflow_y_scroll()
                                .p(px(16.))
                                .font_family(MONO)
                                .text_size(px(11.5))
                                .text_color(t.ink.opacity(0.9))
                                .children(p.body.lines().map(|l| {
                                    let comment = l.trim_start().starts_with('#');
                                    div()
                                        .whitespace_nowrap()
                                        .text_color(if comment {
                                            t.faint
                                        } else {
                                            t.ink.opacity(0.9)
                                        })
                                        .child(if l.is_empty() {
                                            " ".to_string()
                                        } else {
                                            l.to_string()
                                        })
                                })),
                        )
                        .child(
                            div()
                                .h(px(52.))
                                .px(px(16.))
                                .border_t_1()
                                .border_color(t.glass_line)
                                .flex()
                                .items_center()
                                .gap(px(10.))
                                .text_size(px(11.5))
                                .text_color(t.muted)
                                .child(div().flex_1().child(p.note))
                                .children(p.run.as_ref().map(|(ix, fix)| {
                                    let ix = *ix;
                                    let fix = fix.clone();
                                    glow_button("preview-run", "Run it", "↵").on_click(cx.listener(
                                        move |this, _: &ClickEvent, _, cx| {
                                            this.run_one_off(ix, fix.clone(), cx)
                                        },
                                    ))
                                })),
                        ),
                )
                .into_any_element(),
        )
    }
}

/// Keep repainting while a countdown is on screen.
fn window_refresh(cx: &mut Context<Rackline>) {
    cx.spawn(async move |this, cx| {
        cx.background_executor()
            .timer(Duration::from_millis(500))
            .await;
        let _ = this.update(cx, |_, cx| cx.notify());
    })
    .detach();
}

fn note(t: &Theme, ic: &'static str, head: &'static str, body: &'static str) -> Div {
    div().flex().gap(px(10.)).child(icon(ic, 14., t.ok)).child(
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(
                div()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.ink)
                    .child(head),
            )
            .child(div().text_size(px(12.)).text_color(t.muted).child(body)),
    )
}

/// The amber switch from the design.
pub fn toggle(t: &Theme, on: bool, dim: bool) -> Div {
    div()
        .flex_none()
        .w(px(32.))
        .h(px(18.))
        .rounded_full()
        .p(px(2.))
        .flex()
        .when(on, |d| d.justify_end())
        .map(|d| {
            if on {
                d.bg(linear_gradient(
                    90.,
                    linear_color_stop(c(0xFFA21F).opacity(if dim { 0.45 } else { 1. }), 0.),
                    linear_color_stop(c(0xFFC24D).opacity(if dim { 0.45 } else { 1. }), 1.),
                ))
                .shadow(vec![shadow(
                    c(0xFF8A3D).opacity(if dim { 0. } else { 0.45 }),
                    0.,
                    10.,
                    -2.,
                    false,
                )])
            } else {
                d.bg(if t.mode == Mode::Dark {
                    c(0x1A1F22)
                } else {
                    c(0xE2DED5)
                })
                .border_1()
                .border_color(t.glass_line)
            }
        })
        .child(div().size(px(14.)).rounded_full().bg(if on {
            c(0xFFFFFF)
        } else {
            t.muted.opacity(0.7)
        }))
}

/// A default private key to try after the agent.
fn default_identity() -> Option<String> {
    let home = store::home()?;
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .iter()
        .map(|n| home.join(".ssh").join(n))
        .find(|p| p.exists())
        .map(|p| p.display().to_string())
}

fn group_digits(n: u32) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// The pin tumbler lock: one chamber per pin, set pins sit on the shear line.
fn lock_art(f: &Facts, set: &[Pin], hardware: bool, t: Theme) -> impl IntoElement {
    let states: Vec<bool> = PINS.iter().map(|p| set.contains(p)).collect();
    let pts: Vec<String> = PINS
        .iter()
        .map(|p| match p.is_set(f) {
            Some(true) => "set".to_string(),
            _ => format!("+{}", harden::points(*p, f)),
        })
        .collect();
    let dark = t.mode == Mode::Dark;
    div()
        .relative()
        .h(px(270.))
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, w, _| {
                    let ox = f32::from(b.origin.x);
                    let oy = f32::from(b.origin.y);
                    // Cylinder body.
                    let body =
                        Bounds::new(point(px(ox + 16.), px(oy + 8.)), size(px(356.), px(222.)));
                    w.paint_quad(
                        fill(
                            body,
                            if dark {
                                rack::c(0x15191C)
                            } else {
                                rack::c(0xF2EEE6)
                            },
                        )
                        .corner_radii(px(22.))
                        .border_widths(px(1.5))
                        .border_color(if dark {
                            rack::c(0x2A3035)
                        } else {
                            rack::c(0xD8D2C6)
                        }),
                    );
                    let shear = oy + 128.;
                    let n = 6;
                    for i in 0..n {
                        let x = ox + 42. + i as f32 * 54.;
                        let on = states.get(i).copied().unwrap_or(false);
                        let optional = i == 5;
                        // Chamber.
                        let ch = Bounds::new(point(px(x), px(oy + 18.)), size(px(26.), px(176.)));
                        w.paint_quad(
                            fill(
                                ch,
                                if dark {
                                    rack::c(0x0B0D0F)
                                } else {
                                    rack::c(0xE6E1D7)
                                },
                            )
                            .corner_radii(px(6.))
                            .border_widths(px(1.))
                            .border_color(if optional {
                                rack::c(0xFF6369).opacity(0.5)
                            } else if dark {
                                rack::c(0x22282C)
                            } else {
                                rack::c(0xD0C9BC)
                            }),
                        );
                        // Spring.
                        let mut sp = PathBuilder::stroke(px(1.6));
                        sp.move_to(point(px(x + 13.), px(oy + 22.)));
                        for k in 0..6 {
                            let yy = oy + 26. + k as f32 * 6.;
                            let xx = if k % 2 == 0 { x + 5. } else { x + 21. };
                            sp.line_to(point(px(xx), px(yy)));
                        }
                        if let Ok(p) = sp.build() {
                            w.paint_path(
                                p,
                                if dark {
                                    rack::c(0x8A949A)
                                } else {
                                    rack::c(0x7C8488)
                                },
                            );
                        }
                        // Driver pin above, key pin below; set pins meet at the shear line.
                        let gap = if on { 0. } else { 18. };
                        let dr = Bounds::new(
                            point(px(x + 5.), px(oy + 62.)),
                            size(px(16.), px(shear - (oy + 62.) - gap)),
                        );
                        let (top, bot) = if !on {
                            (rack::c(0x4A5156), rack::c(0x333A3F))
                        } else {
                            (rack::c(0xFFD27A), rack::c(0xE0962A))
                        };
                        w.paint_quad(
                            fill(
                                dr,
                                linear_gradient(
                                    90.,
                                    linear_color_stop(bot, 0.),
                                    linear_color_stop(top, 0.5),
                                ),
                            )
                            .corner_radii(px(3.)),
                        );
                        let kp_top = shear - gap;
                        let kp = Bounds::new(point(px(x + 5.), px(kp_top)), size(px(16.), px(34.)));
                        let (kt, kb) = if !on {
                            (rack::c(0x3A4146), rack::c(0x2A3035))
                        } else {
                            (rack::c(0xFF8A3D), rack::c(0xD9531E))
                        };
                        w.paint_quad(
                            fill(
                                kp,
                                linear_gradient(
                                    180.,
                                    linear_color_stop(kt, 0.),
                                    linear_color_stop(kb, 1.),
                                ),
                            )
                            .corner_radii(px(3.)),
                        );
                        let mut tip = PathBuilder::fill();
                        tip.move_to(point(px(x + 5.), px(kp_top + 34.)));
                        tip.line_to(point(px(x + 21.), px(kp_top + 34.)));
                        tip.line_to(point(px(x + 13.), px(kp_top + 44.)));
                        tip.close();
                        if let Ok(p) = tip.build() {
                            w.paint_path(p, kb);
                        }
                        // Marker on the shear line.
                        let dot =
                            Bounds::new(point(px(x + 10.), px(shear - 3.)), size(px(6.), px(6.)));
                        w.paint_quad(
                            fill(
                                dot,
                                if on {
                                    rack::c(0x3DD68C)
                                } else {
                                    rack::c(0xFF6369)
                                },
                            )
                            .corner_radii(px(3.)),
                        );
                    }
                    // The shear line.
                    let mut sl = PathBuilder::stroke(px(1.5));
                    sl.move_to(point(px(ox + 28.), px(shear)));
                    sl.line_to(point(px(ox + 376.), px(shear)));
                    if let Ok(p) = sl.build() {
                        w.paint_path(p, rack::c(0x3DD68C).opacity(0.85));
                    }
                    // The key blade under the pins.
                    let mut k = PathBuilder::fill();
                    k.move_to(point(px(ox + 26.), px(oy + 220.)));
                    k.line_to(point(px(ox + 26.), px(oy + 192.)));
                    for i in 0..n {
                        let x = ox + 42. + i as f32 * 54.;
                        let on = states.get(i).copied().unwrap_or(false);
                        let peak = if on { shear + 44. } else { shear + 64. };
                        k.line_to(point(px(x - 6.), px(oy + 200.)));
                        k.line_to(point(px(x + 13.), px(peak)));
                        k.line_to(point(px(x + 32.), px(oy + 200.)));
                    }
                    k.line_to(point(px(ox + 372.), px(oy + 206.)));
                    k.line_to(point(px(ox + 392.), px(oy + 206.)));
                    k.line_to(point(px(ox + 392.), px(oy + 220.)));
                    k.close();
                    if let Ok(p) = k.build() {
                        w.paint_path(
                            p,
                            linear_gradient(
                                180.,
                                linear_color_stop(rack::c(0xFFC24D), 0.),
                                linear_color_stop(rack::c(0xF08A1C), 1.),
                            ),
                        );
                    }
                    // The hardware key / your key on the right.
                    let dev =
                        Bounds::new(point(px(ox + 388.), px(oy + 156.)), size(px(60.), px(86.)));
                    w.paint_quad(
                        fill(
                            dev,
                            linear_gradient(
                                180.,
                                linear_color_stop(rack::c(0x1B2024), 0.),
                                linear_color_stop(rack::c(0x0E1113), 1.),
                            ),
                        )
                        .corner_radii(px(12.))
                        .border_widths(px(1.))
                        .border_color(rack::c(0x3DD68C).opacity(0.35)),
                    );
                    let gold =
                        Bounds::new(point(px(ox + 397.), px(oy + 165.)), size(px(42.), px(10.)));
                    w.paint_quad(fill(gold, rack::c(0xB8963E)).corner_radii(px(3.)));
                    let ring =
                        Bounds::new(point(px(ox + 404.), px(oy + 190.)), size(px(28.), px(28.)));
                    w.paint_quad(
                        fill(ring, rack::c(0x0E1113))
                            .corner_radii(px(14.))
                            .border_widths(px(2.5))
                            .border_color(rack::c(0x3DD68C)),
                    );
                    let core =
                        Bounds::new(point(px(ox + 413.), px(oy + 199.)), size(px(10.), px(10.)));
                    w.paint_quad(fill(core, rack::c(0x3DD68C)).corner_radii(px(5.)));
                },
            )
            .size_full(),
        )
        .child(
            div()
                .absolute()
                .left(px(380.))
                .top(px(113.))
                .whitespace_nowrap()
                .font_family(MONO)
                .text_size(px(9.5))
                .text_color(t.ok)
                .child("-- SHEAR LINE"),
        )
        .child(
            div()
                .absolute()
                .left(px(28.))
                .top(px(234.))
                .flex()
                .children((0..6).map(|i| {
                    let (label, pts) = match PINS.get(i) {
                        Some(p) => (p.short().to_string(), pts[i].clone()),
                        None => ("ssh port".to_string(), "optional".to_string()),
                    };
                    let opt = i == 5;
                    div()
                        .w(px(54.))
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(2.))
                        .font_family(MONO)
                        .text_size(px(9.))
                        .child(
                            div()
                                .text_color(if opt { t.faint } else { t.ink.opacity(0.85) })
                                .child(label),
                        )
                        .child(
                            div()
                                .text_color(if opt { t.faint } else { t.ok })
                                .child(pts),
                        )
                })),
        )
        .child(
            div()
                .absolute()
                .left(px(388.))
                .top(px(250.))
                .w(px(60.))
                .flex()
                .justify_center()
                .font_family(MONO)
                .text_size(px(9.))
                .text_color(t.muted)
                .child(if hardware { "YubiKey" } else { "your key" }),
        )
}

#[cfg(test)]
mod tests {
    use super::{group_digits, Facts, Pin, PINS};
    use std::collections::HashSet;

    #[test]
    fn digits_are_grouped() {
        assert_eq!(group_digits(3412), "3,412");
        assert_eq!(group_digits(812), "812");
        assert_eq!(group_digits(1_000_000), "1,000,000");
    }

    #[test]
    fn default_selection_is_unset_pins_only() {
        let f = Facts {
            root_login: Some(false),
            password_auth: Some(true),
            ..Default::default()
        };
        let sel: HashSet<Pin> = PINS
            .iter()
            .copied()
            .filter(|p| p.is_set(&f) == Some(false))
            .collect();
        assert!(sel.contains(&Pin::KeysOnly));
        assert!(!sel.contains(&Pin::NoRoot));
    }
}
