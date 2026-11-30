//! The per-server screens: dashboard, terminal and files.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_ssh::stats::human_bytes;

use crate::field::FieldId;
use crate::live::Link;
use crate::rack::led;
use crate::term::{key_bytes, Palette};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline, Screen};

fn hex(c: u32) -> Hsla {
    rgb(c).into()
}

fn card(t: &Theme) -> Div {
    div()
        .rounded(px(14.))
        .bg(if t.mode == Mode::Dark {
            hsla(0., 0., 1., 0.03)
        } else {
            t.panel
        })
        .border_1()
        .border_color(t.glass_line)
}

fn eyebrow(t: &Theme, s: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(10.))
        .text_color(t.muted)
        .font_weight(FontWeight::MEDIUM)
        .child(s.into())
}

fn button(t: &Theme, id: &'static str, label: &'static str, primary: bool) -> Stateful<Div> {
    crate::server::btn(
        t,
        id,
        label,
        if primary {
            crate::server::Btn::Primary
        } else {
            crate::server::Btn::Secondary
        },
    )
}

impl Rackline {
    /// The strip above every server screen: name, link state, and tabs.
    fn server_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let live = self.live.get(&self.selected);
        let (dot, state) = match (u.is_demo(), live.map(|l| &l.link)) {
            (true, _) => (t.faint, "demo server".to_string()),
            (_, Some(Link::Up)) => (t.ok, "connected · host key verified".to_string()),
            (_, Some(Link::Connecting)) => (t.warn, "connecting…".to_string()),
            (_, Some(Link::Failed(_))) => (t.danger, "refused".to_string()),
            (_, None) => (t.faint, "not connected".to_string()),
        };
        let tab = |id: &'static str, label: &'static str, ic: &'static str, s: Screen| {
            let on = self.screen == s;
            div()
                .id(id)
                .h(px(28.))
                .px(px(12.))
                .rounded(px(7.))
                .flex()
                .items_center()
                .gap(px(6.))
                .text_size(px(12.))
                .cursor_pointer()
                .when(on, |d| {
                    d.bg(t.accent_soft)
                        .border_1()
                        .border_color(t.accent.opacity(0.35))
                })
                .text_color(if on { t.ink } else { t.muted })
                .child(icon(ic, 13., if on { t.accent } else { t.muted }))
                .child(label)
                .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| this.go(s, w, cx)))
        };
        div()
            .flex()
            .items_end()
            .gap(px(12.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .mb(px(6.))
                            .child(led(dot, 6.))
                            .child(eyebrow(
                                &t,
                                format!(
                                    "{} · {}@{}:{} · {}",
                                    u.server.label.clone().unwrap_or_else(|| "SSH".into()),
                                    u.server.user,
                                    u.server.host,
                                    u.server.port,
                                    state
                                ),
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(38.))
                            .line_height(px(40.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(u.server.name.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .p(px(3.))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t.glass_line)
                    .child(tab("tab-dash", "Overview", "gauge", Screen::Dashboard))
                    .child(tab(
                        "tab-term",
                        "Terminal",
                        "square-terminal",
                        Screen::Terminal,
                    ))
                    .child(tab("tab-files", "Files", "folder-tree", Screen::Files)),
            )
    }

    /// Shown instead of a screen when there is no usable connection: the
    /// host key comparison, the sign-in form, or a plain reason with a retry.
    pub(crate) fn link_notice(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let t = self.theme;
        let ix = self.selected;
        let u = &self.fleet[ix];
        let live = self.live.get(&ix);
        if let Some(hk) = live
            .and_then(|l| l.host_key.clone())
            .filter(|h| !matches!(h, rackline_ssh::HostKeyError::Revoked { .. }))
        {
            return Some(
                self.host_key_card(ix, u.server.name.clone(), hk, cx)
                    .into_any_element(),
            );
        }
        if let Some(a) = live.and_then(|l| l.auth.clone()) {
            return Some(self.sign_in_card(ix, &a, window, cx).into_any_element());
        }
        let (ic, col, title, body, retry): (&str, Hsla, String, String, bool) = if u.is_demo() {
            (
                "server",
                t.muted,
                "This is a demo server".into(),
                "Add your hosts to ~/.ssh/config and restart Rackline to connect for real. \
                 Rackline reads the file; it never changes it."
                    .into(),
                false,
            )
        } else {
            match live.map(|l| &l.link) {
                Some(Link::Up) => return None,
                Some(Link::Failed(why)) => {
                    let (title, body) = explain_failure(why, &u.server.host, u.server.port);
                    ("plug-zap", t.danger, title, body, true)
                }
                _ => (
                    "loader",
                    t.warn,
                    format!("Connecting to {}…", u.server.name),
                    "Checking the host key against your known_hosts, then signing in with \
                     ssh-agent or your key files."
                        .into(),
                    false,
                ),
            }
        };
        Some(
            card(&t)
                .p(px(22.))
                .border_color(col.opacity(0.35))
                .flex()
                .gap(px(14.))
                .child(
                    div()
                        .size(px(38.))
                        .flex_none()
                        .rounded(px(11.))
                        .bg(col.opacity(0.12))
                        .border_1()
                        .border_color(col.opacity(0.35))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ic, 18., col)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(16.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.ink)
                                .child(title),
                        )
                        .child(
                            div()
                                .mt(px(6.))
                                .text_size(px(12.5))
                                .text_color(t.muted)
                                .whitespace_normal()
                                .child(body),
                        )
                        .when(retry, |d| {
                            d.child(div().mt(px(12.)).flex().child(
                                ghost_button(&t, "link-retry", "Try again").on_click(cx.listener(
                                    move |this, _: &ClickEvent, _, cx| this.reconnect(ix, cx),
                                )),
                            ))
                        }),
                )
                .into_any_element(),
        )
    }

    /// Signing in failed: say what was tried and ask, like `ssh` would, for a
    /// key file and its passphrase or a password. Nothing typed here is saved.
    fn sign_in_card(
        &self,
        ix: usize,
        a: &rackline_ssh::AuthFailure,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let t = self.theme;
        let u = &self.fleet[ix];
        let pw = self.auth_pw;
        let key_hint = a
            .locked
            .first()
            .cloned()
            .or_else(|| u.server.identity_file.clone())
            .unwrap_or_else(|| "~/.ssh/id_ed25519".into());
        let found = local_keys();
        let typed = self.fields[&FieldId::AuthKey].as_str().trim().to_string();
        let labelled = |id: FieldId, label: String, cx: &mut Context<Self>| {
            let on = self.focused(id, window);
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(5.))
                .child(div().text_size(px(11.)).text_color(t.muted).child(label))
                .child(
                    self.input(id, true, 12.5, window, cx)
                        .h(px(34.))
                        .px(px(11.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(if on {
                            t.accent.opacity(0.7)
                        } else {
                            t.glass_line
                        })
                        .bg(t.panel)
                        .flex()
                        .items_center(),
                )
        };
        let tab = |id: &'static str, on: bool, to_pw: bool| {
            div()
                .id(id)
                .h(px(26.))
                .px(px(11.))
                .rounded(px(6.))
                .flex()
                .items_center()
                .text_size(px(12.))
                .cursor_pointer()
                .text_color(if on { t.ink } else { t.muted })
                .when(on, |d| d.bg(t.accent_soft))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.auth_pw = to_pw;
                    cx.notify();
                }))
        };
        let (headline, why) = if a.closed_early && a.typed_wrong.is_none() {
            (
                format!("{} hung up before the right key", u.server.name),
                "Servers allow only a few keys per sign-in (MaxAuthTries). Rackline offered \
                 the keys below and the server closed the connection. Pick the key this \
                 server expects, and Rackline will offer only that one."
                    .to_string(),
            )
        } else if let Some(w) = &a.typed_wrong {
            (
                "That didn't work".to_string(),
                format!("{}. Try again.", capital(w)),
            )
        } else if !a.locked.is_empty() {
            (
                format!("Unlock your key to sign in to {}", u.server.name),
                format!(
                    "{} is protected with a passphrase, and ssh-agent doesn't hold it. Type \
                     the passphrase once; Rackline keeps it in memory until the vault locks.",
                    a.locked.join(", ")
                ),
            )
        } else {
            (
                format!("Sign in to {}", u.server.name),
                format!(
                    "The server didn't accept any key Rackline could find for {}. Choose a key \
                     file, check the user name, or use a password.",
                    a.user
                ),
            )
        };
        let mac_tip =
            cfg!(target_os = "macos") && a.tried.iter().any(|t| t.contains("holds no keys")) && !pw;
        card(&t)
            .p(px(22.))
            .border_color(t.warn.opacity(0.4))
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .gap(px(14.))
                    .child(
                        div()
                            .size(px(38.))
                            .flex_none()
                            .rounded(px(11.))
                            .bg(t.warn.opacity(0.12))
                            .border_1()
                            .border_color(t.warn.opacity(0.35))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("key-round", 18., t.warn)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(5.))
                            .child(
                                div()
                                    .text_size(px(16.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child(headline),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(t.muted)
                                    .whitespace_normal()
                                    .child(why),
                            )
                            .children(a.tried.iter().map(|line| {
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.5))
                                    .text_color(t.faint)
                                    .whitespace_normal()
                                    .child(format!("· {line}"))
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .p(px(3.))
                    .gap(px(2.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(t.glass_line)
                    .w_auto()
                    .self_start()
                    .child(tab("auth-key", !pw, false).child("Key file"))
                    .child(tab("auth-pw", pw, true).child("Password")),
            )
            .child(
                div()
                    .flex()
                    .gap(px(10.))
                    .child(div().w(px(150.)).flex_none().flex().child(labelled(
                        FieldId::AuthUser,
                        format!("User (now {})", u.server.user),
                        cx,
                    )))
                    .when(!pw, |d| {
                        d.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_end()
                                .gap(px(6.))
                                .child(labelled(
                                    FieldId::AuthKey,
                                    "Key file (type a path, or browse)".to_string(),
                                    cx,
                                ))
                                .child(
                                    crate::server::btn(
                                        &t,
                                        "auth-browse",
                                        "Browse…",
                                        crate::server::Btn::Secondary,
                                    )
                                    .h(px(34.))
                                    .flex_none()
                                    .on_click(cx.listener(
                                        |this, _: &ClickEvent, _, cx| this.pick_key_file(cx),
                                    )),
                                ),
                        )
                        .child(labelled(
                            FieldId::AuthPassphrase,
                            "Passphrase".into(),
                            cx,
                        ))
                    })
                    .when(pw, |d| {
                        d.child(labelled(FieldId::AuthPassword, "Password".into(), cx))
                    }),
            )
            .when(!pw && !found.is_empty(), |d| {
                d.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(t.muted)
                                .mr(px(2.))
                                .child("Keys on this computer:"),
                        )
                        .children(found.iter().enumerate().map(|(i, k)| {
                            let on = typed == *k;
                            let k2 = k.clone();
                            div()
                                .id(("auth-found", i))
                                .h(px(24.))
                                .px(px(9.))
                                .rounded(px(6.))
                                .border_1()
                                .border_color(if on {
                                    t.accent.opacity(0.7)
                                } else {
                                    t.glass_line
                                })
                                .bg(if on { t.accent.opacity(0.12) } else { t.panel })
                                .hover(|d| d.border_color(t.accent.opacity(0.5)))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .gap(px(5.))
                                .font_family(MONO)
                                .text_size(px(11.))
                                .text_color(if on { t.ink } else { t.muted })
                                .child(icon("key-round", 11., if on { t.accent } else { t.faint }))
                                .child(k.clone())
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.set_key_file(k2.clone(), cx)
                                }))
                        })),
                )
            })
            .when(pw && !a.password_allowed && a.typed_wrong.is_none(), |d| {
                d.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(t.warn)
                        .whitespace_normal()
                        .child(
                            "This server may not accept passwords (a hardened one shouldn't). \
                             A key is safer.",
                        ),
                )
            })
            .when(mac_tip, |d| {
                d.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(t.muted)
                        .whitespace_normal()
                        .child(format!(
                            "Tip: to stop being asked, add the key to the macOS agent once in \
                             Terminal: ssh-add --apple-use-keychain {key_hint}"
                        )),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(11.))
                            .text_color(t.faint)
                            .child("Kept in memory only, wiped when the vault locks."),
                    )
                    .child(ghost_button(&t, "auth-retry", "Try again").on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| this.reconnect(ix, cx)),
                    ))
                    .child(
                        crate::server::glow_button("auth-go", "Sign in", "↵").on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| this.sign_in(ix, cx)),
                        ),
                    ),
            )
    }

    /// Use what was typed on the sign-in card, then connect again.
    pub fn sign_in(&mut self, ix: usize, cx: &mut Context<Self>) {
        if ix >= self.fleet.len() {
            return;
        }
        let take = |this: &mut Self, id: FieldId| {
            let f = this.fields.get_mut(&id).expect("field");
            let v = zeroize::Zeroizing::new(f.as_str().trim().to_string());
            f.clear();
            v
        };
        let user = take(self, FieldId::AuthUser);
        if !user.is_empty()
            && user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            && self.fleet[ix].server.user != *user
        {
            self.fleet[ix].server.user = user.to_string();
            self.save_vault();
        }
        let mut creds = rackline_ssh::Creds::default();
        if self.auth_pw {
            let pw = take(self, FieldId::AuthPassword);
            if !pw.is_empty() {
                creds.password = Some(pw);
            }
        } else {
            let key = take(self, FieldId::AuthKey);
            let pass = take(self, FieldId::AuthPassphrase);
            let hint = self
                .live
                .get(&ix)
                .and_then(|l| l.auth.as_ref())
                .and_then(|a| a.locked.first().cloned())
                .or_else(|| self.fleet[ix].server.identity_file.clone());
            creds.key = if key.is_empty() {
                hint
            } else {
                Some(key.to_string())
            };
            if !pass.is_empty() {
                creds.passphrase = Some(pass);
            }
        }
        // The same locked key opens the other servers that were waiting on it.
        let shared: Vec<usize> = match &creds.key {
            Some(k) if creds.passphrase.is_some() => (0..self.fleet.len())
                .filter(|&i| i != ix)
                .filter(|i| {
                    self.live
                        .get(i)
                        .and_then(|l| l.auth.as_ref())
                        .is_some_and(|a| a.locked.contains(k))
                })
                .collect(),
            _ => vec![],
        };
        for i in shared {
            self.creds.insert(i, creds.clone());
            self.reconnect(i, cx);
        }
        self.creds.insert(ix, creds);
        self.reconnect(ix, cx);
        cx.notify();
    }
    // ---------------------------------------------------------------- terminal

    /// Terminal grid size that fits the window.
    pub fn fit_terminal(&mut self, window: &mut Window) {
        let (tf, tl) = self.term_px();
        let ts = window.text_system();
        let id = ts.resolve_font(&font(MONO));
        self.cell_w = ts.ch_width(id, px(tf)).map(f32::from).unwrap_or(tf * 0.6);
        let vp = window.viewport_size();
        // window - rail - rack sidebar - page padding - side panel and gap - body padding
        let w = f32::from(vp.width) - 64. - 273. - 52. - 238. - 38.;
        // window - title bar - page padding - hop strip and gap - tabs - body padding
        let bar = if self.hint_up { 78. } else { 0. };
        let h = f32::from(vp.height) - 44. - 42. - 88. - 39. - 30. - bar;
        let cols = ((w / self.cell_w).floor() as usize).clamp(20, 400);
        let rows = ((h / tl).floor() as usize).clamp(5, 200);
        if (cols, rows) != self.term_size {
            self.term_size = (cols, rows);
            for l in self.live.values_mut() {
                if let Some(sh) = l.shell.as_mut() {
                    sh.model.resize(cols, rows);
                    let _ = sh.input.send(rackline_ssh::ShellInput::Resize {
                        cols: cols as u16,
                        rows: rows as u16,
                    });
                }
            }
        }
    }

    pub fn terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.fit_terminal(window);
        let (tf, tl) = self.term_px();
        let t = self.theme;
        let pal = if t.mode == Mode::Dark || !self.data.settings.terminal_follows_theme {
            Palette::NIGHT
        } else {
            Palette::DAY
        };
        let ix = self.selected;
        let notice = self.link_notice(window, cx);
        let sh = self.live.get(&ix).and_then(|l| l.shell.as_ref());
        let snap = sh.map(|s| s.model.snapshot(&pal));
        let hint = snap.as_ref().and_then(|s| {
            let screen = s
                .lines
                .iter()
                .map(|l| l.iter().map(|r| r.text.as_str()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n");
            self.term_hint(ix, &screen)
        });
        if hint.is_some() != self.hint_up {
            self.hint_up = hint.is_some();
            cx.notify();
        }
        let ended = sh.and_then(|s| s.ended);
        let title = sh.and_then(|s| s.model.title.clone());

        let up = self.live.get(&ix).is_some_and(|l| l.link == Link::Up);
        let strip = self.hop_strip(ix, up, title, ended.is_some(), cx);
        let mut body = div()
            .id("terminal")
            .track_focus(&self.term_focus)
            .relative()
            .flex_1()
            .min_h_0()
            .px(px(18.))
            .py(px(14.))
            .overflow_hidden()
            .font_family(MONO)
            .text_size(px(tf))
            .line_height(px(tl))
            .text_color(hex(pal.fg))
            .on_key_down(cx.listener(move |this, ev: &KeyDownEvent, _, cx| {
                this.term_key(ix, ev, cx);
                cx.stop_propagation();
            }))
            .on_scroll(cx.listener(move |this, ev: &ScrollEvent, _, cx| {
                let dy = f32::from(ev.delta.pixel_delta(px(tl)).y);
                let lines = (dy / tl).round() as i32;
                if lines != 0 {
                    if let Some(sh) = this.live.get_mut(&ix).and_then(|l| l.shell.as_mut()) {
                        sh.model.scroll(lines);
                        cx.notify();
                    }
                }
            }))
            .on_click(cx.listener(|this, _: &ClickEvent, w, cx| this.term_focus.focus(w, cx)));

        if let Some(snap) = snap {
            let cw = self.cell_w;
            let mut rows: Vec<AnyElement> = Vec::with_capacity(snap.lines.len());
            for line in &snap.lines {
                if line.is_empty() {
                    rows.push(div().h(px(tl)).into_any_element());
                    continue;
                }
                let mut text = String::new();
                let mut runs = Vec::with_capacity(line.len());
                for r in line {
                    text.push_str(&r.text);
                    let mut f = font(MONO);
                    if r.bold {
                        f.weight = FontWeight::SEMIBOLD;
                    }
                    if r.italic {
                        f.style = FontStyle::Italic;
                    }
                    runs.push(TextRun {
                        len: r.text.len(),
                        font: f,
                        color: hex(r.fg),
                        background_color: r.bg.map(hex),
                        underline: r.underline.then(|| UnderlineStyle {
                            thickness: px(1.),
                            color: Some(hex(r.fg)),
                            wavy: false,
                        }),
                        strikethrough: r.strike.then(|| StrikethroughStyle {
                            thickness: px(1.),
                            color: Some(hex(r.fg)),
                        }),
                    });
                }
                rows.push(
                    div()
                        .h(px(tl))
                        .whitespace_nowrap()
                        .child(StyledText::new(text).with_runs(runs))
                        .into_any_element(),
                );
            }
            body = body.child(div().relative().children(rows).when_some(
                snap.cursor.filter(|_| ended.is_none()),
                |d, (r, c)| {
                    let focused = self.term_focus.is_focused(window);
                    let cur = div()
                        .absolute()
                        .left(px(c as f32 * cw))
                        .top(px(r as f32 * tl))
                        .w(px(cw))
                        .h(px(tl));
                    d.child(if focused {
                        cur.bg(t.accent.opacity(0.85))
                    } else {
                        cur.border_1().border_color(t.accent)
                    })
                },
            ));
            if let Some(code) = ended {
                body = body.child(div().mt(px(8.)).text_color(t.muted).child(format!(
                    "─ shell ended{} ─",
                    code.map_or(String::new(), |c| format!(" with status {c}"))
                )));
            }
            if snap.scrolled_back > 0 {
                body = body.child(
                    div()
                        .absolute()
                        .right(px(14.))
                        .bottom(px(10.))
                        .px(px(8.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(t.accent_soft)
                        .text_size(px(10.5))
                        .text_color(t.accent)
                        .child(format!("↑ {} lines back", snap.scrolled_back)),
                );
            }
        }

        let (cols, rows) = self.term_size;
        let term_card = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .rounded(px(14.))
            .bg(hex(pal.bg))
            .border_1()
            .border_color(t.glass_line)
            .overflow_hidden()
            .shadow(vec![BoxShadow {
                color: hsla(0., 0., 0., if t.mode == Mode::Dark { 0.9 } else { 0.12 }),
                offset: point(px(0.), px(24.)),
                blur_radius: px(48.),
                spread_radius: px(-24.),
                inset: false,
            }])
            .child(self.term_tabs(cols, rows, cx))
            .child(body)
            .when_some(hint, |d, h| d.child(self.hint_bar(ix, h, cx)));

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(match notice {
                Some(n) => n,
                None => strip.into_any_element(),
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .gap(px(12.))
                    .child(term_card)
                    .child(self.term_side(cx)),
            )
    }

    fn term_key(&mut self, ix: usize, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        let k = &ev.keystroke;
        let m = k.modifiers;
        let Some(sh) = self.live.get_mut(&ix).and_then(|l| l.shell.as_mut()) else {
            return;
        };
        if sh.ended.is_some() {
            return;
        }
        // Snippets: Alt+1..4 type a command, without pressing Enter for you.
        if m.alt && !m.control && !m.platform {
            if let Some(cmd) = k
                .key
                .parse::<usize>()
                .ok()
                .and_then(|n| crate::server::SNIPPETS.get(n.wrapping_sub(1)))
            {
                let _ = sh
                    .input
                    .send(rackline_ssh::ShellInput::Bytes(cmd.1.as_bytes().to_vec()));
                return;
            }
        }
        // Platform shortcuts: paste, and Cmd+1..9 to switch tabs. Everything
        // else with Cmd/Super stays with the app.
        if m.platform {
            if let Ok(n @ 1..=9) = k.key.parse::<usize>() {
                let open: Vec<usize> = (0..self.fleet.len())
                    .filter(|i| self.live.get(i).is_some_and(|l| l.shell.is_some()))
                    .collect();
                if let Some(&i) = open.get(n - 1) {
                    self.selected = i;
                    cx.notify();
                }
                return;
            }
            if k.key == "v" {
                if let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    let bytes = sh.model.paste_bytes(&text);
                    let _ = sh.input.send(rackline_ssh::ShellInput::Bytes(bytes));
                }
            }
            return;
        }
        if let Some(bytes) = key_bytes(
            &k.key,
            k.key_char.as_deref(),
            m.control,
            m.alt,
            m.shift,
            sh.model.app_cursor(),
        ) {
            sh.model.scroll_to_bottom();
            let _ = sh.input.send(rackline_ssh::ShellInput::Bytes(bytes));
            cx.notify();
        }
    }

    // ---------------------------------------------------------------- files

    pub fn files_screen(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let ix = self.selected;
        let fs = self.live.get(&ix).and_then(|l| l.files.as_ref());
        let notice = self.link_notice(window, cx);

        let mut page = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(14.))
            .when(t.rack, |d| d.child(self.server_header(cx)));
        if let Some(n) = notice {
            return page.child(n);
        }
        let Some(fs) = fs else {
            let ix = self.selected;
            let err = self.live.get(&ix).and_then(|l| l.files_err.clone());
            return page.child(
                card(&t)
                    .p(px(18.))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .text_color(t.muted)
                    .child(match &err {
                        Some(e) => format!(
                            "The file browser could not open: {e}. The server needs the SFTP \
                             subsystem (Subsystem sftp in sshd_config). The terminal still works."
                        ),
                        None => "Opening SFTP…".into(),
                    })
                    .when(err.is_some(), |d| {
                        d.child(div().flex().child(
                            ghost_button(&t, "sftp-retry", "Try again").on_click(cx.listener(
                                move |this, _: &ClickEvent, _, cx| this.open_files(ix, cx),
                            )),
                        ))
                    }),
            );
        };

        let crumbs = {
            let mut parts: Vec<(String, String)> = vec![("/".into(), "/".into())];
            let mut acc = String::new();
            for seg in fs.cwd.split('/').filter(|s| !s.is_empty()) {
                acc.push('/');
                acc.push_str(seg);
                parts.push((seg.to_string(), acc.clone()));
            }
            parts
        };
        let toolbar = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .font_family(MONO)
                    .text_size(px(12.))
                    .children(crumbs.into_iter().enumerate().map(|(i, (name, path))| {
                        div()
                            .id(SharedString::from(format!("crumb-{i}")))
                            .flex()
                            .items_center()
                            .gap(px(2.))
                            .when(i > 1, |d| d.child(div().text_color(t.faint).child("/")))
                            .child(
                                div()
                                    .px(px(4.))
                                    .rounded(px(4.))
                                    .text_color(t.ink)
                                    .cursor_pointer()
                                    .hover(|d| d.bg(t.accent_soft))
                                    .child(name),
                            )
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.browse(ix, path.clone(), cx)
                            }))
                    })),
            )
            .when(fs.busy, |d| {
                d.child(
                    div()
                        .font_family(MONO)
                        .text_size(px(11.))
                        .text_color(t.warn)
                        .child("working…"),
                )
            })
            .child(button(&t, "f-up", "Up", false).on_click(cx.listener(
                move |this, _: &ClickEvent, _, cx| {
                    if let Some(cwd) = this
                        .live
                        .get(&ix)
                        .and_then(|l| l.files.as_ref())
                        .map(|f| f.cwd.clone())
                    {
                        this.browse(ix, rackline_ssh::sftp::remote_parent(&cwd), cx);
                    }
                },
            )))
            .child(button(&t, "f-up-load", "Upload…", false).on_click(
                cx.listener(move |this, _: &ClickEvent, _, cx| this.upload_into_cwd(ix, cx)),
            ))
            .child(button(&t, "f-download", "Download", true).on_click(
                cx.listener(move |this, _: &ClickEvent, _, cx| this.download_selected(ix, cx)),
            ));

        let header = div()
            .flex()
            .items_center()
            .gap(px(12.))
            .px(px(14.))
            .h(px(28.))
            .text_size(px(9.5))
            .text_color(t.faint)
            .child(div().flex_1().child("NAME"))
            .child(div().w(px(90.)).child("SIZE"))
            .child(div().w(px(96.)).child("MODE"))
            .child(div().w(px(110.)).child("NOTE"));

        let rows = fs.entries.iter().enumerate().map(|(i, e)| {
            let sel = fs.selected == Some(i);
            let secret = is_secret(&e.name);
            let exposed = secret && e.world_readable();
            let ic = if e.is_dir {
                "folder"
            } else if secret {
                "file-lock"
            } else {
                "file-text"
            };
            let col = if e.is_dir {
                t.accent
            } else if exposed {
                t.danger
            } else {
                t.muted
            };
            let name = e.name.clone();
            let is_dir = e.is_dir;
            div()
                .id(SharedString::from(format!("f-{i}")))
                .flex()
                .items_center()
                .gap(px(12.))
                .px(px(14.))
                .h(px(32.))
                .border_t_1()
                .border_color(t.glass_line)
                .cursor_pointer()
                .when(sel, |d| d.bg(t.accent_soft))
                .hover(|d| d.bg(hsla(0., 0., 0.5, 0.06)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(9.))
                        .child(icon(ic, 14., col))
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(12.))
                                .text_color(t.ink)
                                .truncate()
                                .child(format!("{}{}", e.name, if e.is_link { " ↗" } else { "" })),
                        ),
                )
                .child(
                    div()
                        .w(px(90.))
                        .font_family(MONO)
                        .text_size(px(11.))
                        .text_color(t.muted)
                        .child(if e.is_dir {
                            "—".into()
                        } else {
                            human_bytes(e.size)
                        }),
                )
                .child(
                    div()
                        .w(px(96.))
                        .font_family(MONO)
                        .text_size(px(11.))
                        .text_color(if exposed { t.danger } else { t.muted })
                        .child(e.mode_string()),
                )
                .child(
                    div()
                        .w(px(110.))
                        .font_family(MONO)
                        .text_size(px(10.5))
                        .text_color(t.danger)
                        .child(if exposed { "readable by all" } else { "" }),
                )
                .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                    let Some(fs) = this.live.get_mut(&ix).and_then(|l| l.files.as_mut()) else {
                        return;
                    };
                    if is_dir && ev.click_count() >= 2 {
                        let next = rackline_ssh::sftp::remote_join(&fs.cwd, &name);
                        this.browse(ix, next, cx);
                    } else {
                        fs.selected = Some(i);
                        cx.notify();
                    }
                }))
        });

        let note = fs.note.clone().map(|(ok, msg)| {
            div()
                .px(px(14.))
                .py(px(9.))
                .border_t_1()
                .border_color(t.glass_line)
                .flex()
                .items_center()
                .gap(px(8.))
                .text_size(px(12.))
                .text_color(if ok { t.ok } else { t.danger })
                .child(icon(
                    if ok { "check" } else { "triangle-alert" },
                    13.,
                    if ok { t.ok } else { t.danger },
                ))
                .child(msg)
        });

        page = page.child(toolbar).child(
            card(&t)
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(header)
                .child(
                    div()
                        .id("file-list")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .children(rows),
                )
                .children(note)
                .child(
                    div()
                        .px(px(14.))
                        .py(px(8.))
                        .border_t_1()
                        .border_color(t.glass_line)
                        .font_family(MONO)
                        .text_size(px(10.5))
                        .text_color(t.faint)
                        .child(
                            "Downloads are saved owner-only (0600). Uploads never overwrite and \
                             never gain write bits. Double-click a folder to open it.",
                        ),
                ),
        );
        page
    }
}

/// Files that usually hold secrets and should not be world-readable.
pub fn is_secret(name: &str) -> bool {
    let n = name.to_lowercase();
    n == ".env"
        || n.starts_with(".env.")
        || n.ends_with(".pem")
        || n.ends_with(".key")
        || (n.starts_with("id_") && !n.ends_with(".pub"))
        || n == "credentials"
        || n == ".netrc"
        || n == ".pgpass"
}

/// Where one real server stands, for the empty states: a short status, its
/// colour, and the button that fixes it.
pub enum Standing {
    Up,
    Connecting,
    SignIn(String),
    HostKey,
    Down(String),
}

impl Rackline {
    pub fn standing(&self, ix: usize) -> Standing {
        let Some(l) = self.live.get(&ix) else {
            return Standing::Connecting;
        };
        if l.host_key.is_some() {
            return Standing::HostKey;
        }
        if let Some(a) = &l.auth {
            return Standing::SignIn(if a.locked.is_empty() {
                format!("no key accepted for {}", a.user)
            } else {
                "key needs its passphrase".into()
            });
        }
        match &l.link {
            Link::Up => Standing::Up,
            Link::Connecting => Standing::Connecting,
            Link::Failed(w) => Standing::Down(
                explain_failure(w, &self.fleet[ix].server.host, self.fleet[ix].server.port).0,
            ),
        }
    }

    /// True when at least one real server is signed in.
    pub fn any_up(&self) -> bool {
        (0..self.fleet.len())
            .any(|i| !self.fleet[i].is_demo() && matches!(self.standing(i), Standing::Up))
    }

    /// The shared empty state for screens that read from servers: what is
    /// missing, every server's status, and the button that fixes each one.
    pub fn offline_state(
        &self,
        icon_name: &'static str,
        title: &'static str,
        body: &'static str,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let t = self.theme;
        let reals: Vec<usize> = (0..self.fleet.len())
            .filter(|&i| !self.fleet[i].is_demo())
            .collect();
        let connecting = reals
            .iter()
            .any(|&i| matches!(self.standing(i), Standing::Connecting));
        let rows = reals.iter().map(|&i| {
            let u = &self.fleet[i];
            let (col, status, action): (Hsla, String, Option<&'static str>) = match self.standing(i)
            {
                Standing::Up => (t.ok, "connected".into(), None),
                Standing::Connecting => (t.warn, "connecting…".into(), None),
                Standing::SignIn(w) => (t.warn, w, Some("Sign in")),
                Standing::HostKey => (t.danger, "host key changed".into(), Some("Compare keys")),
                Standing::Down(w) => (t.danger, w, Some("Retry")),
            };
            div()
                .id(SharedString::from(format!("standing-{i}")))
                .h(px(44.))
                .px(px(14.))
                .flex()
                .items_center()
                .gap(px(12.))
                .border_t_1()
                .border_color(t.glass_line)
                .child(div().size(px(8.)).flex_none().rounded_full().bg(col))
                .child(
                    div()
                        .w(px(170.))
                        .flex_none()
                        .truncate()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.ink)
                        .child(u.server.name.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(MONO)
                        .text_size(px(11.))
                        .text_color(col)
                        .child(status),
                )
                .children(action.map(|a| {
                    ghost_button(&t, "fix", a).on_click(cx.listener(
                        move |this, _: &ClickEvent, w, cx| {
                            if a == "Retry" {
                                this.reconnect(i, cx);
                            } else {
                                this.selected = i;
                                this.go(Screen::Dashboard, w, cx);
                            }
                            cx.notify();
                        },
                    ))
                }))
        });
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .items_center()
            .pt(px(70.))
            .px(px(30.))
            .child(
                div()
                    .w_full()
                    .max_w(px(620.))
                    .flex()
                    .flex_col()
                    .gap(px(18.))
                    .child(
                        div()
                            .size(px(48.))
                            .rounded(px(13.))
                            .bg(t.accent_soft)
                            .border_1()
                            .border_color(t.accent.opacity(0.35))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon(icon_name, 22., t.accent)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(26.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(t.muted)
                                    .whitespace_normal()
                                    .child(if connecting {
                                        "Connecting to your servers now. This fills in as soon as one signs in."
                                    } else {
                                        body
                                    }),
                            ),
                    )
                    .child(
                        card(&t)
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .h(px(38.))
                                    .px(px(14.))
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .flex_1()
                                            .text_size(px(10.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.muted)
                                            .child("YOUR SERVERS"),
                                    )
                                    .child(ghost_button(&t, "retry-all", "Retry all").on_click(
                                        cx.listener(|this, _: &ClickEvent, _, cx| {
                                            for i in 0..this.fleet.len() {
                                                if !this.fleet[i].is_demo()
                                                    && !matches!(this.standing(i), Standing::Up)
                                                {
                                                    this.reconnect(i, cx);
                                                }
                                            }
                                            cx.notify();
                                        }),
                                    )),
                            )
                            .children(rows)
                            .when(reals.is_empty(), |d| {
                                d.child(
                                    div()
                                        .px(px(14.))
                                        .py(px(14.))
                                        .border_t_1()
                                        .border_color(t.glass_line)
                                        .text_size(px(12.5))
                                        .text_color(t.muted)
                                        .child("No servers yet. Add one with + in the rack."),
                                )
                            }),
                    ),
            )
            .into_any_element()
    }
}

/// A secondary button, for retries and other next steps.
/// Private keys in ~/.ssh, as `~/.ssh/name`, so a sign-in can offer them.
pub fn local_keys() -> Vec<String> {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return vec![];
    };
    let dir = std::path::Path::new(&home).join(".ssh");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return vec![];
    };
    let mut keys: Vec<String> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".pub") || name.starts_with("known_hosts") || name == "config" {
                return None;
            }
            let mut head = [0u8; 64];
            let n =
                std::io::Read::read(&mut std::fs::File::open(e.path()).ok()?, &mut head).ok()?;
            let head = String::from_utf8_lossy(&head[..n]);
            (head.starts_with("-----BEGIN") && head.contains("PRIVATE KEY"))
                .then(|| format!("~/.ssh/{name}"))
        })
        .collect();
    keys.sort_by_key(|k| (!k.contains("id_"), k.clone()));
    keys.truncate(6);
    keys
}

impl Rackline {
    pub fn set_key_file(&mut self, path: String, cx: &mut Context<Self>) {
        if let Some(f) = self.fields.get_mut(&FieldId::AuthKey) {
            f.text = zeroize::Zeroizing::new(path);
        }
        cx.notify();
    }

    /// Open the system file picker for a private key.
    pub fn pick_key_file(&mut self, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Use this key".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else {
                return;
            };
            let Some(p) = paths.into_iter().next() else {
                return;
            };
            let mut s = p.to_string_lossy().to_string();
            if let Some(home) = std::env::var_os("HOME") {
                let home = home.to_string_lossy().to_string();
                if !home.is_empty() && s.starts_with(&home) {
                    s = format!("~{}", &s[home.len()..]);
                }
            }
            // A .pub file was picked: use the private key beside it.
            if let Some(stem) = s.strip_suffix(".pub") {
                s = stem.to_string();
            }
            let _ = this.update(cx, |this, cx| this.set_key_file(s, cx));
        })
        .detach();
    }
}

pub fn ghost_button(t: &Theme, id: &'static str, label: &'static str) -> Stateful<Div> {
    crate::server::btn(t, id, label, crate::server::Btn::Secondary)
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// Turn a connection error into a title and a plain next step.
pub fn explain_failure(why: &str, host: &str, port: u16) -> (String, String) {
    let w = why.to_lowercase();
    if w.contains("timed out") {
        (
            format!("{host} didn't answer"),
            format!(
                "Nothing answered on port {port} within 15 seconds. Check the server is \
                 running, the address and port are right, and no firewall blocks you."
            ),
        )
    } else if w.contains("connection refused") {
        (
            format!("Nothing is listening on port {port}"),
            format!(
                "{host} answered, but no SSH server is listening on port {port}. If SSH \
                 runs on another port, set Port in ~/.ssh/config."
            ),
        )
    } else if w.contains("failed to lookup")
        || w.contains("nodename")
        || w.contains("name or service")
    {
        (
            format!("Can't find {host}"),
            "That name doesn't resolve. Check the HostName in ~/.ssh/config.".into(),
        )
    } else if w.contains("revoked") {
        (
            "This server's key is revoked".into(),
            "known_hosts marks the key it presents as revoked, so Rackline will not \
             connect. Remove the @revoked line only if you're sure."
                .into(),
        )
    } else if w.contains("send error") || w.contains("disconnect") || w.contains("connection reset")
    {
        (
            format!("{host} closed the connection"),
            format!(
                "The server hung up part-way through. Usually it saw too many keys \
                 (MaxAuthTries) or a firewall such as fail2ban blocked you. Check \
                 `ssh -v {host}` in a terminal, then Try again."
            ),
        )
    } else if w.contains("scan") {
        ("Connected, but the scan failed".into(), capital(why))
    } else {
        ("Rackline could not connect".into(), capital(why))
    }
}

#[cfg(test)]
mod tests {
    use super::is_secret;

    #[test]
    fn secrets_are_recognised() {
        for s in [
            ".env",
            ".env.production",
            "server.pem",
            "tls.key",
            "id_ed25519",
            ".pgpass",
        ] {
            assert!(is_secret(s), "{s}");
        }
        for s in ["id_ed25519.pub", "README.md", "environment.ts", "keys"] {
            assert!(!is_secret(s), "{s}");
        }
    }
}
