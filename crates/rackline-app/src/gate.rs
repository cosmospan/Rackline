//! The way in: first-run import (design 01), creating the vault, and the lock
//! screen (design 02). Also auto-lock and saving the vault.

use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_import::Candidate;
use rackline_vault::{KdfParams, Session};
use zeroize::Zeroizing;

use crate::field::{FieldEvent, FieldId};
use crate::rack::{self, c};
use crate::server::{bloom, glass, glow_button};
use crate::store::{self, LocalKey, VaultData};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, live, Rackline, Screen};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// No vault yet: import servers and create one.
    Welcome,
    /// A vault exists and is locked.
    Locked,
    /// Unlocked (or the demo).
    Open,
}

/// State of the first-run flow.
pub struct Welcome {
    /// 0 import, 1 lock the vault, 2 set the pins, 3 open.
    pub step: usize,
    pub cands: Vec<Candidate>,
    pub picked: Vec<bool>,
    pub known: usize,
    pub keys: Vec<LocalKey>,
    pub agent: bool,
    pub scan_ms: f32,
    pub has_config: bool,
    pub use_known: bool,
    pub use_keys: bool,
    pub err: Option<String>,
    pub creating: bool,
    pub lock_after: u32,
}

impl Welcome {
    pub fn scan() -> Self {
        let t0 = Instant::now();
        let text = store::ssh_config_text();
        let cands = text
            .as_deref()
            .map(rackline_import::parse_ssh_config)
            .unwrap_or_default();
        let picked = cands.iter().map(|c| c.selected).collect();
        let known = live::known_hosts().len();
        let keys = store::local_keys();
        Self {
            step: 0,
            picked,
            known,
            keys,
            agent: std::env::var_os("SSH_AUTH_SOCK").is_some_and(|s| !s.is_empty()),
            scan_ms: t0.elapsed().as_secs_f32(),
            has_config: text.is_some(),
            cands,
            use_known: true,
            use_keys: true,
            err: None,
            creating: false,
            lock_after: 15,
        }
    }

    fn picked_count(&self) -> usize {
        self.picked.iter().filter(|p| **p).count()
    }
}

/// Rough password strength in bits: length times the size of the alphabet
/// used. Only for the meter; the real protection is Argon2id.
pub fn strength_bits(pw: &str) -> f32 {
    let mut pool = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool += 33;
    }
    let n = pw.chars().count() as f32;
    if pool == 0 {
        return 0.;
    }
    n * (pool as f32).log2()
}

/// Group tag from the host name, as in the import table.
pub fn tag_of(name: &str, production: bool) -> &'static str {
    let n = name.to_lowercase();
    if production || n.contains("prod") {
        "prod"
    } else if ["staging", "stage", "dev", "test", "qa"]
        .iter()
        .any(|k| n.contains(k))
    {
        "staging"
    } else {
        "personal"
    }
}

fn now_hm() -> String {
    jiff::ZonedDateTime::now().strftime("%H:%M").to_string()
}

impl Rackline {
    // ----------------------------------------------------------- lifecycle

    /// Note activity, for auto-lock.
    pub fn touch(&mut self) {
        self.last_active = Instant::now();
    }

    /// Minutes until auto-lock.
    pub fn lock_in_min(&self) -> u64 {
        let after = Duration::from_secs(self.data.settings.lock_after_min.max(1) as u64 * 60);
        let idle = self.last_active.elapsed();
        after.saturating_sub(idle).as_secs().div_ceil(60)
    }

    /// Check for idle once in a while; lock when it is time.
    pub fn start_autolock(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_secs(10))
                .await;
            let ok = this.update(cx, |this, cx| {
                if this.session.is_some() && this.lock_in_min() == 0 {
                    this.lock(cx);
                }
                if this.data.settings.schedule_daylight {
                    this.apply_settings();
                }
                cx.notify();
            });
            if ok.is_err() {
                break;
            }
        })
        .detach();
    }

    /// Lock now: close every connection, wipe the key and the rack.
    pub fn lock(&mut self, cx: &mut Context<Self>) {
        if self.session.is_none() {
            return;
        }
        self.save_vault();
        self.epoch += 1;
        for (_, l) in self.live.drain() {
            if let Some(c) = l.conn {
                live::rt().spawn(async move { c.close().await });
            }
        }
        self.session = None;
        self.fleet.clear();
        self.keys.clear();
        self.backups.clear();
        self.backups_at = None;
        self.close_all_tunnels();
        if let Some(t) = self.agent.take().and_then(|r| r.task) {
            t.abort();
        }
        self.revoked.clear();
        self.creds.clear();
        self.hk_confirm = None;
        self.selected = 0;
        self.screen = Screen::Rack;
        self.locked_at = Some(now_hm());
        self.phase = Phase::Locked;
        for f in self.fields.values_mut() {
            f.clear();
        }
        self.unlock_err = None;
        cx.notify();
    }

    /// Write the vault with the held key. Quiet if nothing is unlocked
    /// (the demo has no vault).
    pub fn save_vault(&mut self) {
        let Some(s) = self.session.clone() else {
            return;
        };
        let Some(path) = store::vault_path() else {
            return;
        };
        // A server still in the add flow is saved only once it is slotted in.
        let adding = self.add.as_ref().and_then(|f| f.ix);
        self.data.servers = self
            .fleet
            .iter()
            .enumerate()
            .filter(|(i, u)| !u.is_demo() && Some(*i) != adding)
            .map(|(_, u)| u.server.clone())
            .collect();
        if let Err(e) = s.save_file(&path, &self.data) {
            self.toast = Some(format!("Could not save the vault: {e}"));
        }
    }

    /// The vault opened: load the rack and start the read-only scans.
    fn opened(&mut self, s: Session, mut data: VaultData, cx: &mut Context<Self>) {
        data.last_unlock = Some(now_hm());
        self.fleet = crate::fleet::from_servers(&data.servers);
        self.data = data;
        self.apply_settings();
        self.session = Some(Arc::new(s));
        self.phase = Phase::Open;
        self.touch();
        self.save_vault();
        for ix in 0..self.fleet.len() {
            self.ensure_live(ix, cx);
        }
        cx.notify();
    }

    pub fn unlock(&mut self, cx: &mut Context<Self>) {
        if self.unlocking {
            return;
        }
        let f = self.fields.get_mut(&FieldId::Unlock).expect("field");
        if f.as_str().is_empty() {
            return;
        }
        let pw = Zeroizing::new(f.as_str().to_string());
        f.clear();
        let Some(path) = store::vault_path() else {
            return;
        };
        self.unlocking = true;
        self.unlock_err = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = live::rt()
                .spawn_blocking(move || Session::open_file::<VaultData>(&path, pw.as_bytes()))
                .await;
            let _ = this.update(cx, |this, cx| {
                this.unlocking = false;
                match res {
                    Ok(Ok((s, d))) => this.opened(s, d, cx),
                    Ok(Err(e)) => {
                        this.failed_unlocks += 1;
                        this.unlock_err = Some(e.to_string());
                    }
                    Err(e) => this.unlock_err = Some(e.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Create the vault from the welcome flow.
    fn create_vault(&mut self, cx: &mut Context<Self>) {
        let Some(w) = self.welcome.as_mut() else {
            return;
        };
        if w.creating {
            return;
        }
        let pw = self.fields[&FieldId::NewPassword].as_str().to_string();
        let pw = Zeroizing::new(pw);
        if pw.chars().count() < 12 {
            w.err = Some("Use at least 12 characters. A short sentence works well.".into());
            cx.notify();
            return;
        }
        if pw.as_str() != self.fields[&FieldId::ConfirmPassword].as_str() {
            w.err = Some("The two passwords are different.".into());
            cx.notify();
            return;
        }
        let Some(path) = store::vault_path() else {
            w.err = Some("Could not find a folder for the vault.".into());
            cx.notify();
            return;
        };
        w.err = None;
        w.creating = true;
        let servers: Vec<_> = w
            .cands
            .iter()
            .zip(&w.picked)
            .filter(|(_, p)| **p)
            .map(|(c, _)| c.server.clone())
            .collect();
        let mut data = VaultData {
            version: 1,
            servers,
            ..Default::default()
        };
        data.settings.lock_after_min = w.lock_after;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = live::rt()
                .spawn_blocking(move || {
                    let s = Session::create(pw.as_bytes(), KdfParams::default())?;
                    s.save_file(&path, &data)?;
                    Ok::<_, rackline_vault::VaultError>((s, data))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                for id in [FieldId::NewPassword, FieldId::ConfirmPassword] {
                    if let Some(f) = this.fields.get_mut(&id) {
                        f.clear();
                    }
                }
                let Some(w) = this.welcome.as_mut() else {
                    return;
                };
                w.creating = false;
                match res {
                    Ok(Ok((s, d))) => {
                        w.step = 2;
                        this.opened(s, d, cx);
                        // Stay on the welcome flow for step 3.
                        this.phase = Phase::Welcome;
                    }
                    Ok(Err(e)) => w.err = Some(e.to_string()),
                    Err(e) => w.err = Some(e.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Key presses for every text field.
    pub fn field_key(
        &mut self,
        id: FieldId,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.touch();
        let Some(f) = self.fields.get_mut(&id) else {
            return;
        };
        let e = f.key(ev, cx);
        match (id, e) {
            (_, FieldEvent::None) => return,
            (FieldId::Unlock, FieldEvent::Submit) => self.unlock(cx),
            (FieldId::NewPassword, FieldEvent::Submit) => self.fields[&FieldId::ConfirmPassword]
                .focus
                .focus(window, cx),
            (FieldId::AgentAsk, FieldEvent::Submit) => self.agent_send(cx),
            (FieldId::TunnelLocal, FieldEvent::Submit) => {
                self.fields[&FieldId::TunnelRemote].focus.focus(window, cx)
            }
            (FieldId::TunnelRemote, FieldEvent::Submit) => self.open_tunnel(cx),
            (FieldId::AuthUser, FieldEvent::Submit) => {
                let next = if self.auth_pw {
                    FieldId::AuthPassword
                } else {
                    FieldId::AuthKey
                };
                self.fields[&next].focus.focus(window, cx)
            }
            (FieldId::AuthKey, FieldEvent::Submit) => self.fields[&FieldId::AuthPassphrase]
                .focus
                .focus(window, cx),
            (FieldId::AuthPassphrase | FieldId::AuthPassword, FieldEvent::Submit) => {
                self.sign_in(self.selected, cx)
            }
            (
                FieldId::AgentEndpoint | FieldId::AgentModel | FieldId::AgentKey,
                FieldEvent::Submit,
            ) => self.agent_save_setup(cx),
            (FieldId::OldPassword, FieldEvent::Submit) => {
                self.fields[&FieldId::NewPassword].focus.focus(window, cx)
            }
            (FieldId::ConfirmPassword, FieldEvent::Submit) => {
                if self.phase == Phase::Open {
                    self.on_password_submit(cx)
                } else {
                    self.create_vault(cx)
                }
            }
            (FieldId::Unlock, FieldEvent::Changed) => self.unlock_err = None,
            (FieldId::AddHost | FieldId::AddUser | FieldId::AddName, FieldEvent::Submit) => {
                self.add_server_submit(cx)
            }
            _ => {}
        }
        cx.stop_propagation();
        cx.notify();
    }

    /// A text field: focus on click, keys routed to [`Self::field_key`].
    pub fn input(
        &self,
        id: FieldId,
        mono: bool,
        size: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let f = &self.fields[&id];
        div()
            .id(SharedString::from(format!("field-{id:?}")))
            .track_focus(&f.focus)
            .cursor(CursorStyle::IBeam)
            .on_key_down(cx.listener(move |this, ev: &KeyDownEvent, window, cx| {
                this.field_key(id, ev, window, cx)
            }))
            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.fields[&id].focus.focus(window, cx);
                cx.notify();
            }))
            .child(f.view(&self.theme, window, mono, size))
    }

    pub fn focused(&self, id: FieldId, window: &Window) -> bool {
        self.fields[&id].focus.is_focused(window)
    }

    // ---------------------------------------------------------- lock (02)

    pub fn lock_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        if !self.fields[&FieldId::Unlock].focus.is_focused(window) && !self.unlocking {
            self.fields[&FieldId::Unlock].focus.focus(window, cx);
        }
        let focused = self.focused(FieldId::Unlock, window);
        // Nothing about the contents is readable while locked, not even a count.
        let count = format!(
            "Your servers, settings and agent key are sealed on {}.",
            store::this_device()
        );

        // The ring: dotted halo, outer ring, glowing disc, and an arc that
        // fills while Argon2id derives the key.
        let ring = div()
            .relative()
            .size(px(196.))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .absolute()
                    .inset_0()
                    .rounded_full()
                    .border_1()
                    .border_color(c(0xFF8A3D).opacity(0.22))
                    .bg(c(0xFF8A3D).opacity(0.03)),
            )
            .child(
                div()
                    .absolute()
                    .inset(px(16.))
                    .rounded_full()
                    .border_1()
                    .border_dashed()
                    .border_color(c(0xFF8A3D).opacity(0.25)),
            )
            .child(
                div().absolute().inset(px(6.)).child(
                    crate::server::ring(
                        if self.unlocking { 0.72 } else { 0.24 },
                        c(0xFF6A3D),
                        c(0xFFB224).opacity(0.0),
                        hsla(0., 0., 0., 0.),
                        2.,
                    )
                    .size_full(),
                ),
            )
            .child(
                div()
                    .size(px(114.))
                    .rounded_full()
                    .border_1()
                    .border_color(c(0xFFB224).opacity(0.35))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(c(0x1C1712), 0.),
                        linear_color_stop(c(0x0B0A09), 1.),
                    ))
                    .shadow(vec![
                        rack::shadow(c(0xFF8A3D).opacity(0.45), 0., 46., 2., false),
                        rack::shadow(hsla(0., 0., 1., 0.08), 1., 0., 0., true),
                    ])
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icon(
                        if self.unlocking {
                            "loader"
                        } else {
                            "lock-keyhole"
                        },
                        52.,
                        c(0xFFA05A),
                    )),
            );

        let err = self.unlock_err.clone();
        let input = div()
            .h(px(36.))
            .px(px(12.))
            .rounded(px(8.))
            .bg(if dark { c(0x0A0B0C) } else { c(0xFFFFFF) })
            .border_1()
            .border_color(if err.is_some() {
                t.danger
            } else if focused {
                t.accent
            } else {
                t.glass_line
            })
            .when(focused, |d| {
                d.shadow(vec![rack::shadow(
                    t.accent.opacity(0.25),
                    0.,
                    0.,
                    3.,
                    false,
                )])
            })
            .flex()
            .items_center()
            .child(
                self.input(FieldId::Unlock, true, 13., window, cx)
                    .flex_1()
                    .h_full()
                    .flex()
                    .items_center(),
            );

        let card = glass(&t)
            .w(px(420.))
            .p(px(18.))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.muted)
                    .child("Master password"),
            )
            .child(input)
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(if err.is_some() { t.danger } else { t.faint })
                    .child(match &err {
                        Some(e) => {
                            let mut s = format!("{}.", capitalise(e));
                            if self.failed_unlocks > 2 {
                                s.push_str(" Caps Lock?");
                            }
                            s
                        }
                        None if self.unlocking => {
                            "Deriving the key with Argon2id on this device…".into()
                        }
                        None => "Never stored. Argon2id derives the key on this device.".into(),
                    }),
            )
            .child(
                div()
                    .mt(px(6.))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(11.5))
                            .text_color(t.faint)
                            .child(format!(
                                "Auto-lock after {} min idle",
                                self.data.settings.lock_after_min
                            )),
                    )
                    .child(
                        glow_button("unlock", "Unlock", "↵")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.unlock(cx))),
                    ),
            );

        let badge = |ic: &'static str, col: Hsla, text: String| {
            div()
                .h(px(26.))
                .px(px(12.))
                .rounded_full()
                .border_1()
                .border_color(t.glass_line)
                .bg(hsla(0., 0., 1., if dark { 0.02 } else { 0.6 }))
                .flex()
                .items_center()
                .gap(px(7.))
                .text_size(px(11.5))
                .text_color(t.muted)
                .child(icon(ic, 12., col))
                .child(text)
        };

        let user = crate::initials();
        let pill = div()
            .h(px(26.))
            .pl(px(4.))
            .pr(px(12.))
            .rounded_full()
            .border_1()
            .border_color(t.glass_line)
            .bg(hsla(0., 0., 1., if dark { 0.03 } else { 0.7 }))
            .flex()
            .items_center()
            .gap(px(7.))
            .child(
                div()
                    .size(px(17.))
                    .rounded_full()
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(c(0xFFC24D), 0.),
                        linear_color_stop(c(0xFF8A3D), 1.),
                    ))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(7.5))
                    .font_weight(FontWeight::BOLD)
                    .text_color(c(0x1A1204))
                    .child(user),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(t.ink)
                    .child("Personal vault"),
            );

        let footer = div()
            .h(px(46.))
            .flex_none()
            .px(px(16.))
            .border_t_1()
            .border_color(t.glass_line)
            .flex()
            .items_center()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .font_family(MONO)
                    .text_size(px(10.5))
                    .text_color(t.faint)
                    .child(rack::led(c(0xFFB224), 5.))
                    .child(match &self.locked_at {
                        Some(at) => format!("locked {at} · 0 sessions left open"),
                        None => "locked · 0 sessions open".into(),
                    }),
            )
            .child(div().flex_1())
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(t.faint)
                    .child("Forgot it? Nobody can reset it, not even us."),
            );

        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.void)
            .overflow_hidden()
            .when(dark, |d| {
                d.child(
                    bloom(c(0xFF8A3D).opacity(0.20), 700.)
                        .left(px(570.))
                        .top(px(120.)),
                )
                .child(
                    bloom(c(0xFF6A3D).opacity(0.07), 500.)
                        .right(px(-160.))
                        .bottom(px(-200.)),
                )
            })
            .child(
                div()
                    .h(px(44.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(7.))
                    .child(icon("lock", 12., t.muted))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.muted)
                            .child("Rackline · Locked"),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .items_center()
                    .pt(px(56.))
                    .child(pill)
                    .child(div().mt(px(28.)).child(ring))
                    .child(
                        div()
                            .mt(px(30.))
                            .text_size(px(40.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Unlock your rack"),
                    )
                    .child(
                        div()
                            .mt(px(8.))
                            .text_size(px(13.5))
                            .text_color(t.muted)
                            .child(count),
                    )
                    .child(div().mt(px(26.)).child(card))
                    .child(
                        div()
                            .mt(px(22.))
                            .flex()
                            .gap(px(8.))
                            .child(badge("shield", t.ok, "XChaCha20-Poly1305".into()))
                            .child(badge(
                                "hard-drive",
                                t.muted,
                                format!("Stored only on {}", store::this_device()),
                            ))
                            .child(badge("eye-off", t.muted, "Zero telemetry".into())),
                    ),
            )
            .child(footer)
            .into_any_element()
    }

    // ------------------------------------------------------- welcome (01)

    pub fn welcome_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let step = self.welcome.as_ref().map_or(0, |w| w.step);
        let main: AnyElement = match step {
            0 => self.import_step(window, cx),
            1 => self.lock_step(window, cx),
            _ => self.pins_step(cx),
        };
        let (title, right) = ("Set up Rackline", format!("Step {} of 4", step + 1));
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.void)
            .overflow_hidden()
            .when(dark, |d| {
                d.child(
                    bloom(c(0xFF8A3D).opacity(0.10), 600.)
                        .left(px(-200.))
                        .top(px(-260.)),
                )
            })
            .child(
                div()
                    .h(px(44.))
                    .flex_none()
                    .relative()
                    .flex()
                    .items_center()
                    .justify_center()
                    .border_b_1()
                    .border_color(t.glass_line)
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(title),
                    )
                    .child(
                        div()
                            .absolute()
                            .right(px(16.))
                            .top(px(14.))
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.faint)
                            .child(right),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .child(self.welcome_side(step))
                    .child(div().flex_1().min_w_0().flex().flex_col().child(main)),
            )
            .into_any_element()
    }

    fn welcome_side(&self, step: usize) -> Div {
        let t = self.theme;
        let w = self.welcome.as_ref();
        let n = w.map_or(0, |w| w.picked_count());
        let worst = w.and_then(|w| {
            w.cands
                .iter()
                .zip(&w.picked)
                .find(|(c, p)| **p && !c.warnings.is_empty())
                .map(|(c, _)| c.server.name.clone())
        });
        let steps: [(&str, String); 4] = [
            ("Import servers", "from ~/.ssh/config".into()),
            ("Lock the vault", "a master password".into()),
            (
                "Set the pins",
                worst
                    .map(|n| format!("harden {n}"))
                    .unwrap_or_else(|| "harden a server".into()),
            ),
            (
                "Open your rack",
                format!("{n} server{}", if n == 1 { "" } else { "s" }),
            ),
        ];
        let item =
            |i: usize, (name, sub): (&str, String)| {
                let on = i == step;
                let done = i < step;
                div()
                    .relative()
                    .px(px(14.))
                    .py(px(12.))
                    .rounded(px(10.))
                    .flex()
                    .gap(px(12.))
                    .when(on, |d| {
                        d.bg(c(0xFFB224).opacity(0.07))
                            .border_1()
                            .border_color(c(0xFFB224).opacity(0.35))
                    })
                    .child(
                        div()
                            .flex_none()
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
                                    .shadow(vec![
                                        rack::shadow(c(0xFF8A3D).opacity(0.6), 0., 14., -2., false),
                                    ])
                                } else if done {
                                    d.border_1()
                                        .border_color(t.ok.opacity(0.5))
                                        .text_color(t.ok)
                                } else {
                                    d.border_1().border_color(t.glass_line).text_color(t.faint)
                                }
                            })
                            .child(if done {
                                icon("check", 12., t.ok).into_any_element()
                            } else {
                                format!("{}", i + 1).into_any_element()
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if on || done { t.ink } else { t.muted })
                                    .child(name.to_string()),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.5))
                                    .text_color(t.faint)
                                    .child(sub),
                            ),
                    )
            };
        let promise = |ic: &'static str, s: &'static str| {
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .text_size(px(12.))
                .text_color(t.ink.opacity(0.85))
                .child(icon(ic, 13., t.ok))
                .child(s)
        };
        div()
            .w(px(256.))
            .flex_none()
            .h_full()
            .px(px(14.))
            .pt(px(22.))
            .pb(px(14.))
            .border_r_1()
            .border_color(t.glass_line)
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .px(px(10.))
                    .mb(px(20.))
                    .child(
                        div()
                            .size(px(36.))
                            .rounded(px(9.))
                            .bg(linear_gradient(
                                180.,
                                linear_color_stop(c(0xFFC24D), 0.),
                                linear_color_stop(c(0xFF6A3D), 1.),
                            ))
                            .shadow(vec![rack::shadow(
                                c(0xFF8A3D).opacity(0.5),
                                4.,
                                18.,
                                -4.,
                                false,
                            )])
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("rows-3", 20., c(0x2A1606))),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child("Rackline"),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.))
                                    .text_color(t.faint)
                                    .child(concat!(env!("CARGO_PKG_VERSION"), " · Apache-2.0")),
                            ),
                    ),
            )
            .children(steps.into_iter().enumerate().map(|(i, s)| item(i, s)))
            .child(div().flex_1())
            .child(
                div()
                    .p(px(13.))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t.ok.opacity(0.25))
                    .bg(t.ok.opacity(0.04))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(9.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ok)
                            .child(format!("STAYS ON {}", store::this_device().to_uppercase())),
                    )
                    .child(promise("user-x", "No account or sign-up"))
                    .child(promise("server-off", "Nothing installed on servers"))
                    .child(promise("eye-off", "No telemetry, ever"))
                    .child(promise("github", "Open source, read every line")),
            )
    }

    fn import_step(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let filter = self.fields[&FieldId::ImportFilter].as_str().to_lowercase();
        let w = self.welcome.as_ref().expect("welcome");
        let n = w.picked_count();
        let jumps = w.cands.iter().filter(|c| c.server.jump.is_some()).count();
        let hw = w.keys.iter().filter(|k| k.hardware).count();

        let source = |id: &'static str,
                      ic: &'static str,
                      name: &'static str,
                      sub: String,
                      on: Option<bool>| {
            let on_ = on.unwrap_or(false);
            div()
                .id(id)
                .flex_1()
                .h(px(58.))
                .px(px(12.))
                .rounded(px(10.))
                .flex()
                .items_center()
                .gap(px(11.))
                .cursor_pointer()
                .map(|d| match on {
                    Some(true) => d
                        .border_1()
                        .border_color(c(0xFFB224).opacity(0.55))
                        .bg(c(0xFFB224).opacity(0.05)),
                    Some(false) => d.border_1().border_color(t.glass_line),
                    None => d.border_1().border_dashed().border_color(t.glass_line),
                })
                .child(
                    div()
                        .size(px(30.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(t.glass_line)
                        .bg(hsla(0., 0., 1., if dark { 0.03 } else { 0.7 }))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ic, 15., if on_ { t.ink } else { t.muted })),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(if on.is_some() { t.ink } else { t.muted })
                                .child(name),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.faint)
                                .child(sub),
                        ),
                )
                .child(check_box(&t, on_, false))
        };

        let all = n == w.cands.len() && n > 0;
        let some = n > 0 && !all;
        let head = div()
            .h(px(28.))
            .px(px(14.))
            .flex()
            .items_center()
            .border_b_1()
            .border_color(t.glass_line)
            .text_size(px(11.))
            .text_color(t.muted)
            .child(
                div()
                    .id("pick-all")
                    .w(px(30.))
                    .cursor_pointer()
                    .child(check_box(&t, all || some, some))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(w) = this.welcome.as_mut() {
                            let v = !all;
                            for p in w.picked.iter_mut() {
                                *p = v;
                            }
                        }
                        cx.notify();
                    })),
            )
            .child(div().w(px(184.)).child("Host"))
            .child(div().w(px(244.)).child("Address"))
            .child(div().w(px(224.)).child("Key"))
            .child(div().flex_1().child("Group"));

        let rows: Vec<AnyElement> = w
            .cands
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                filter.is_empty()
                    || c.server.name.to_lowercase().contains(&filter)
                    || c.server.host.to_lowercase().contains(&filter)
            })
            .map(|(i, cand)| {
                let s = &cand.server;
                let on = w.picked[i];
                let risky = cand.warnings.iter().any(|w| w.contains("password"));
                let forge = !cand.selected;
                let addr = if let Some(j) = &s.jump {
                    div()
                        .flex()
                        .gap(px(6.))
                        .child(s.host.clone())
                        .child(div().text_color(c(0x6CC4FF)).child(format!("via {j}")))
                } else {
                    div().child(format!("{}@{}", s.user, s.host))
                };
                let key = if risky {
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .text_color(t.danger)
                        .child(icon("triangle-alert", 11., t.danger))
                        .child("password login")
                } else {
                    div().child(
                        s.identity_file
                            .as_deref()
                            .map(store::key_name)
                            .unwrap_or_else(|| "default key".into()),
                    )
                };
                let tag = tag_of(&s.name, s.production);
                let group = if forge {
                    div().text_color(t.faint).child("not a server")
                } else {
                    let prod = tag == "prod";
                    div().flex().child(
                        div()
                            .px(px(6.))
                            .py(px(1.))
                            .rounded(px(4.))
                            .border_1()
                            .border_color(if prod {
                                c(0xFFB224).opacity(0.45)
                            } else {
                                t.glass_line
                            })
                            .bg(if prod {
                                c(0xFFB224).opacity(0.08)
                            } else {
                                hsla(0., 0., 1., 0.03)
                            })
                            .text_color(if prod { t.accent } else { t.muted })
                            .child(tag),
                    )
                };
                div()
                    .id(SharedString::from(format!("cand-{i}")))
                    .h(px(38.))
                    .px(px(14.))
                    .flex()
                    .items_center()
                    .border_b_1()
                    .border_color(t.glass_line)
                    .cursor_pointer()
                    .when(risky && on, |d| d.bg(t.danger.opacity(0.04)))
                    .hover(|d| d.bg(hsla(0., 0., 1., 0.02)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(w) = this.welcome.as_mut() {
                            w.picked[i] = !w.picked[i];
                        }
                        cx.notify();
                    }))
                    .child(div().w(px(30.)).child(check_box(&t, on, false)))
                    .child(
                        div()
                            .w(px(184.))
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if forge { t.faint } else { t.ink })
                            .child(s.name.clone()),
                    )
                    .child(
                        addr.w(px(244.))
                            .font_family(MONO)
                            .text_size(px(11.5))
                            .text_color(t.muted),
                    )
                    .child(
                        key.w(px(224.))
                            .font_family(MONO)
                            .text_size(px(11.5))
                            .text_color(t.muted),
                    )
                    .child(group.flex_1().font_family(MONO).text_size(px(10.5)))
                    .into_any_element()
            })
            .collect();

        let empty = w.cands.is_empty();
        let table = glass(&t)
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .h(px(44.))
                    .px(px(14.))
                    .flex()
                    .items_center()
                    .border_b_1()
                    .border_color(t.glass_line)
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Hosts in ~/.ssh/config"),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.muted)
                            .mr(px(10.))
                            .child(format!("{n} of {} selected", w.cands.len())),
                    )
                    .child(
                        div()
                            .w(px(188.))
                            .h(px(26.))
                            .px(px(8.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(t.glass_line)
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(icon("search", 11., t.faint))
                            .child(
                                self.input(FieldId::ImportFilter, false, 11.5, window, cx)
                                    .flex_1()
                                    .h_full()
                                    .flex()
                                    .items_center(),
                            ),
                    ),
            )
            .child(head)
            .child(
                div()
                    .id("cands")
                    .max_h(px(300.))
                    .overflow_y_scroll()
                    .children(rows)
                    .when(empty, |d| {
                        d.child(
                            div()
                                .p(px(18.))
                                .text_size(px(12.5))
                                .text_color(t.muted)
                                .child(if w.has_config {
                                    "No servers in ~/.ssh/config. You can start empty and add them from the rack."
                                } else {
                                    "There is no ~/.ssh/config on this computer. Start empty and add servers from the rack."
                                }),
                        )
                    }),
            );

        let warn = w
            .cands
            .iter()
            .zip(&w.picked)
            .find(|(c, p)| **p && !c.warnings.is_empty())
            .map(|(c, _)| (c.server.name.clone(), c.warnings.join(" and ")));
        let banner = warn.map(|(name, why)| {
            div()
                .h(px(40.))
                .px(px(14.))
                .rounded(px(10.))
                .border_1()
                .border_color(t.danger.opacity(0.35))
                .bg(t.danger.opacity(0.06))
                .flex()
                .items_center()
                .gap(px(10.))
                .child(icon("shield-alert", 14., t.danger))
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(t.ink)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("{name} {why}.")),
                )
                .child(
                    div()
                        .flex_1()
                        .text_size(px(12.5))
                        .text_color(t.muted)
                        .child("It comes in as-is, and step 3 offers to fix it."),
                )
        });

        let fact = |k: &'static str, v: String| {
            div()
                .flex_1()
                .px(px(14.))
                .py(px(11.))
                .flex()
                .flex_col()
                .gap(px(5.))
                .child(
                    div()
                        .text_size(px(9.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.faint)
                        .child(k),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(11.5))
                        .text_color(t.muted)
                        .child(v),
                )
        };
        let facts = div()
            .rounded(px(10.))
            .border_1()
            .border_color(t.glass_line)
            .flex()
            .child(fact("STORED IN", store::vault_path_short()))
            .child(div().w(px(1.)).bg(t.glass_line))
            .child(fact("ENCRYPTED WITH", "XChaCha20-Poly1305".into()))
            .child(div().w(px(1.)).bg(t.glass_line))
            .child(fact("PRIVATE KEYS", "referenced, never copied".into()));

        let label = if n == 0 {
            "Continue".to_string()
        } else {
            format!("Import {n} server{}", if n == 1 { "" } else { "s" })
        };
        let label: &'static str = Box::leak(label.into_boxed_str());

        let body = div()
            .flex_1()
            .min_h_0()
            .px(px(32.))
            .pt(px(28.))
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .items_end()
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(26.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child("Import your servers"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(t.muted)
                                    .child(format!(
                                        "Rackline found your SSH setup. Pick what comes in. It goes straight into an encrypted vault on {}.",
                                        store::this_device()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .h(px(24.))
                            .px(px(9.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(t.ok.opacity(0.4))
                            .bg(t.ok.opacity(0.06))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.ok)
                            .child(icon("scan-line", 11., t.ok))
                            .child(format!("scanned ~/.ssh in {:.1} s", w.scan_ms.max(0.1))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(10.))
                    .child(source(
                        "src-config",
                        "file-code-2",
                        "~/.ssh/config",
                        format!(
                            "{} hosts{}",
                            w.cands.len(),
                            if jumps > 0 {
                                format!(" · {jumps} jump")
                            } else {
                                String::new()
                            }
                        ),
                        Some(w.has_config),
                    ))
                    .child(
                        source(
                            "src-known",
                            "fingerprint",
                            "known_hosts",
                            format!("{} keys to pin", w.known),
                            Some(w.use_known),
                        )
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            if let Some(w) = this.welcome.as_mut() {
                                w.use_known = !w.use_known;
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        source(
                            "src-keys",
                            "key-round",
                            "Keys + agent",
                            format!(
                                "{} keys{}",
                                w.keys.len(),
                                if hw > 0 {
                                    " · security key".to_string()
                                } else if w.agent {
                                    " · agent".to_string()
                                } else {
                                    String::new()
                                }
                            ),
                            Some(w.use_keys),
                        )
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            if let Some(w) = this.welcome.as_mut() {
                                w.use_keys = !w.use_keys;
                            }
                            cx.notify();
                        })),
                    )
                    .child(source(
                        "src-hand",
                        "file-plus-2",
                        "Add by hand",
                        "later, from the rack".into(),
                        None,
                    )),
            )
            .child(table)
            .children(banner)
            .child(facts);

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(body)
            .child(
                div()
                    .h(px(62.))
                    .flex_none()
                    .px(px(32.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(icon("file-cog", 13., t.faint))
                    .child(div().flex_1().text_size(px(12.)).text_color(t.muted).child(
                        "Your config file stays as it is. Rackline reads it and never rewrites it.",
                    ))
                    .child(
                        div()
                            .id("start-empty")
                            .px(px(12.))
                            .h(px(34.))
                            .flex()
                            .items_center()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.ink)
                            .cursor_pointer()
                            .child("Start empty")
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                if let Some(w) = this.welcome.as_mut() {
                                    for p in w.picked.iter_mut() {
                                        *p = false;
                                    }
                                    w.step = 1;
                                }
                                this.fields[&FieldId::NewPassword].focus.focus(window, cx);
                                cx.notify();
                            })),
                    )
                    .child(glow_button("do-import", label, "↵").on_click(cx.listener(
                        |this, _: &ClickEvent, window, cx| {
                            if let Some(w) = this.welcome.as_mut() {
                                w.step = 1;
                            }
                            this.fields[&FieldId::NewPassword].focus.focus(window, cx);
                            cx.notify();
                        },
                    ))),
            )
            .into_any_element()
    }

    fn lock_step(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let w = self.welcome.as_ref().expect("welcome");
        let pw = self.fields[&FieldId::NewPassword].as_str();
        let bits = strength_bits(pw);
        let (word, col) = if pw.is_empty() {
            ("", t.faint)
        } else if pw.chars().count() < 12 {
            ("too short", t.danger)
        } else if bits < 60. {
            ("ok", t.warn)
        } else if bits < 90. {
            ("strong", t.ok)
        } else {
            ("very strong", t.ok)
        };
        let segs = ((bits / 20.).floor() as usize).min(5);
        let creating = w.creating;
        let err = w.err.clone();
        let lock_after = w.lock_after;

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
                        .when(focused, |d| {
                            d.shadow(vec![rack::shadow(
                                t.accent.opacity(0.22),
                                0.,
                                0.,
                                3.,
                                false,
                            )])
                        })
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

        let f1 = field(self, FieldId::NewPassword, "Master password", window, cx);
        let f2 = field(self, FieldId::ConfirmPassword, "Type it again", window, cx);
        let opt = |id: &'static str, m: u32| {
            let on = lock_after == m;
            div()
                .id(id)
                .h(px(28.))
                .px(px(12.))
                .rounded(px(6.))
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(px(12.))
                .when(on, |d| {
                    d.bg(hsla(0., 0., 1., if dark { 0.06 } else { 0.9 }))
                        .text_color(t.ink)
                })
                .when(!on, |d| d.text_color(t.muted))
                .child(format!("{m} min"))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if let Some(w) = this.welcome.as_mut() {
                        w.lock_after = m;
                    }
                    cx.notify();
                }))
        };

        let card = glass(&t)
            .w(px(520.))
            .p(px(22.))
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(f1)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(div().flex_1().flex().gap(px(4.)).children((0..5).map(|i| {
                        div().flex_1().h(px(4.)).rounded(px(2.)).bg(if i < segs {
                            col
                        } else {
                            t.glass_line
                        })
                    })))
                    .child(
                        div()
                            .w(px(80.))
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(col)
                            .child(word),
                    ),
            )
            .child(f2)
            .child(
                div()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.))
                            .text_color(t.muted)
                            .child("Lock after idle"),
                    )
                    .child(
                        div()
                            .flex()
                            .p(px(2.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(t.glass_line)
                            .child(opt("la-5", 5))
                            .child(opt("la-15", 15))
                            .child(opt("la-60", 60)),
                    ),
            )
            .children(err.map(|e| div().text_size(px(12.)).text_color(t.danger).child(e)));

        let point = |ic: &'static str, head: &'static str, body: &'static str| {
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
        };

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_1()
                    .px(px(32.))
                    .pt(px(28.))
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(26.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Lock the vault"),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(t.muted)
                            .child("One master password opens your rack. It never leaves this device and nobody can reset it, so pick one you will remember."),
                    )
                    .child(
                        div()
                            .mt(px(20.))
                            .flex()
                            .gap(px(28.))
                            .child(card)
                            .child(
                                div()
                                    .flex_1()
                                    .pt(px(6.))
                                    .flex()
                                    .flex_col()
                                    .gap(px(16.))
                                    .child(point(
                                        "fingerprint",
                                        "Argon2id, 64 MiB",
                                        "Guessing costs an attacker real memory and time for every try.",
                                    ))
                                    .child(point(
                                        "shield",
                                        "XChaCha20-Poly1305",
                                        "The whole vault is sealed; any change to the file is detected.",
                                    ))
                                    .child(point(
                                        "key-round",
                                        "Keys stay where they are",
                                        "The vault points at your key files. It never copies them.",
                                    ))
                                    .child(point(
                                        "timer",
                                        "Locks itself",
                                        "When idle, Rackline closes every session and forgets the key.",
                                    )),
                            ),
                    ),
            )
            .child(
                div()
                    .h(px(62.))
                    .flex_none()
                    .px(px(32.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(icon("info", 13., t.faint))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.))
                            .text_color(t.muted)
                            .child(format!("The vault is written to {}.", store::vault_path_short())),
                    )
                    .child(
                        div()
                            .id("lock-back")
                            .px(px(12.))
                            .h(px(34.))
                            .flex()
                            .items_center()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.ink)
                            .cursor_pointer()
                            .child("Back")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                if let Some(w) = this.welcome.as_mut() {
                                    w.step = 0;
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        glow_button(
                            "create-vault",
                            if creating { "Creating…" } else { "Create vault" },
                            "↵",
                        )
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.create_vault(cx))),
                    ),
            )
            .into_any_element()
    }

    fn pins_step(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let w = self.welcome.as_ref().expect("welcome");
        let risky: Vec<(String, String)> = w
            .cands
            .iter()
            .zip(&w.picked)
            .filter(|(c, p)| **p && !c.warnings.is_empty())
            .map(|(c, _)| (c.server.name.clone(), c.warnings.join(", ")))
            .collect();
        let n = self.fleet.len();
        let first = risky.first().map(|r| r.0.clone());
        let rows = risky.iter().map(|(name, why)| {
            div()
                .h(px(44.))
                .px(px(14.))
                .border_b_1()
                .border_color(t.glass_line)
                .flex()
                .items_center()
                .gap(px(10.))
                .child(icon("shield-alert", 14., t.danger))
                .child(
                    div()
                        .w(px(180.))
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.ink)
                        .child(name.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .font_family(MONO)
                        .text_size(px(11.5))
                        .text_color(t.danger)
                        .child(why.clone()),
                )
        });
        let open = |harden: Option<String>| {
            move |this: &mut Rackline,
                  _: &ClickEvent,
                  _: &mut Window,
                  cx: &mut Context<Rackline>| {
                this.welcome = None;
                this.phase = Phase::Open;
                if let Some(name) = &harden {
                    if let Some(i) = this.fleet.iter().position(|u| &u.server.name == name) {
                        this.selected = i;
                        this.screen = Screen::Pins;
                    }
                }
                cx.notify();
            }
        };
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_1()
                    .px(px(32.))
                    .pt(px(28.))
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .text_size(px(11.))
                            .text_color(t.ok)
                            .child(icon("circle-check", 13., t.ok))
                            .child(format!(
                                "Vault created · {n} server{} inside",
                                if n == 1 { "" } else { "s" }
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(26.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Set the pins"),
                    )
                    .child(div().text_size(px(13.)).text_color(t.muted).child(if risky.is_empty() {
                        "Nothing in your SSH config looks risky. The first read-only scan runs when the rack opens."
                    } else {
                        "These servers came in with risky settings. Harden one now, or later from Security. Every change is shown first and can be undone."
                    }))
                    .when(!risky.is_empty(), |d| {
                        d.child(
                            glass(&t)
                                .mt(px(18.))
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .children(rows),
                        )
                    }),
            )
            .child(
                div()
                    .h(px(62.))
                    .flex_none()
                    .px(px(32.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(div().flex_1())
                    .when_some(first.clone(), |d, name| {
                        d.child(
                            div()
                                .id("pins-later")
                                .px(px(12.))
                                .h(px(34.))
                                .flex()
                                .items_center()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .cursor_pointer()
                                .child("Later")
                                .on_click(cx.listener(open(None))),
                        )
                        .child(
                            glow_button(
                                "pins-now",
                                Box::leak(format!("Harden {name}").into_boxed_str()),
                                "↵",
                            )
                            .on_click(cx.listener(open(Some(name)))),
                        )
                    })
                    .when(first.is_none(), |d| {
                        d.child(
                            glow_button("open-rack", "Open your rack", "↵")
                                .on_click(cx.listener(open(None))),
                        )
                    }),
            )
            .into_any_element()
    }
}

/// The design's amber check box (or a dash when some are picked).
pub fn check_box(t: &Theme, on: bool, dash: bool) -> Div {
    div()
        .size(px(16.))
        .rounded(px(4.))
        .flex()
        .items_center()
        .justify_center()
        .map(|d| {
            if on {
                d.bg(linear_gradient(
                    180.,
                    linear_color_stop(c(0xFFC24D), 0.),
                    linear_color_stop(c(0xFFA21F), 1.),
                ))
                .child(icon(
                    if dash { "minus" } else { "check" },
                    11.,
                    c(0x1A1204),
                ))
            } else {
                d.border_1().border_color(t.muted.opacity(0.5))
            }
        })
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}
