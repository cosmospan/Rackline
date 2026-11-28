//! The per-server screens: dashboard, terminal and files.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_ssh::stats::human_bytes;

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
    let d = div()
        .id(id)
        .h(px(30.))
        .px(px(14.))
        .rounded(px(8.))
        .flex()
        .items_center()
        .gap(px(6.))
        .text_size(px(12.5))
        .cursor_pointer();
    if primary {
        d.bg(linear_gradient(
            180.,
            linear_color_stop(rgb(0xFFC24D), 0.),
            linear_color_stop(rgb(0xFF8A3D), 1.),
        ))
        .text_color(t.accent_ink)
        .font_weight(FontWeight::SEMIBOLD)
        .child(label)
    } else {
        d.bg(hsla(0., 0., 0.5, 0.08))
            .border_1()
            .border_color(t.glass_line)
            .text_color(t.ink)
            .hover(|d| d.bg(hsla(0., 0., 0.5, 0.14)))
            .child(label)
    }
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

    /// Shown instead of a screen when there is no usable connection.
    fn link_notice(&self) -> Option<AnyElement> {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let (ic, col, title, body): (&str, Hsla, String, String) = if u.is_demo() {
            (
                "server",
                t.muted,
                "This is a demo server".into(),
                "Add your hosts to ~/.ssh/config and restart Rackline to connect for real. \
                 Rackline reads the file; it never changes it."
                    .into(),
            )
        } else {
            match self.live.get(&self.selected).map(|l| &l.link) {
                Some(Link::Up) => return None,
                Some(Link::Failed(why)) => (
                    "shield-alert",
                    t.danger,
                    "Connection refused".into(),
                    format!(
                        "{why}\n\nRackline only connects when the server proves it is the \
                         same machine you trusted before."
                    ),
                ),
                _ => (
                    "loader",
                    t.warn,
                    "Connecting…".into(),
                    "Checking the host key against your known_hosts, then signing in with \
                     ssh-agent or your IdentityFile."
                        .into(),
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
                        ),
                )
                .into_any_element(),
        )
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
        let notice = self.link_notice();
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

    pub fn files_screen(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let ix = self.selected;
        let fs = self.live.get(&ix).and_then(|l| l.files.as_ref());
        let notice = self.link_notice();

        let mut page = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(self.server_header(cx));
        if let Some(n) = notice {
            return page.child(n);
        }
        let Some(fs) = fs else {
            return page.child(
                card(&t)
                    .p(px(18.))
                    .text_color(t.muted)
                    .child("Opening SFTP…"),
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
