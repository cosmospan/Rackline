//! Rackline: a native, agentless VPS manager.

mod assets;
mod fleet;
mod live;
mod rack;
mod screens;
mod term;
mod theme;

use std::borrow::Cow;
use std::collections::HashMap;

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::{Backups, Severity};

use fleet::Unit;
use rack::{blank_panel, faceplate, led, rail, sev_color, UNIT_H};
use theme::{Mode, Theme, MONO, SANS};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Screen {
    Rack,
    Dashboard,
    Terminal,
    Files,
}

pub struct Rackline {
    theme: Theme,
    fleet: Vec<Unit>,
    selected: usize,
    screen: Screen,
    live: HashMap<usize, live::Live>,
    known: Vec<rackline_import::KnownHost>,
    term_focus: FocusHandle,
    /// Columns and rows that fit the terminal panel.
    term_size: (usize, usize),
    /// Width of one terminal cell, measured from the font.
    cell_w: f32,
}

const RAIL: &[&str] = &[
    "server",
    "square-terminal",
    "folder-tree",
    "shield-half",
    "container",
    "cable",
    "scroll-text",
];

pub fn icon(name: &str, size: f32, color: Hsla) -> Svg {
    svg()
        .path(SharedString::from(format!("icons/{name}.svg")))
        .size(px(size))
        .text_color(color)
}

impl Rackline {
    fn new(cx: &mut Context<Self>) -> Self {
        let mode = std::env::var("RACKLINE_THEME").ok();
        let theme = if mode.as_deref() == Some("light") {
            Theme::light()
        } else {
            Theme::dark()
        };
        let mut this = Self {
            theme,
            fleet: fleet::from_ssh_config().unwrap_or_else(fleet::demo),
            selected: 0,
            screen: Screen::Rack,
            live: HashMap::new(),
            known: live::known_hosts(),
            term_focus: cx.focus_handle(),
            term_size: (100, 30),
            cell_w: 0.,
        };
        // Scan every real server once, read-only, in the background.
        for ix in 0..this.fleet.len() {
            this.ensure_live(ix, cx);
        }
        if let Ok(s) = std::env::var("RACKLINE_SCREEN") {
            this.screen = match s.as_str() {
                "dashboard" => Screen::Dashboard,
                "terminal" => Screen::Terminal,
                "files" => Screen::Files,
                _ => Screen::Rack,
            };
        }
        this
    }

    /// Switch screens, opening what the new screen needs.
    pub fn go(&mut self, screen: Screen, window: &mut Window, cx: &mut Context<Self>) {
        self.screen = screen;
        let ix = self.selected;
        match screen {
            Screen::Terminal => {
                self.open_shell(ix, cx);
                self.term_focus.focus(window, cx);
            }
            Screen::Files => self.open_files(ix, cx),
            Screen::Dashboard => self.ensure_live(ix, cx),
            Screen::Rack => {}
        }
        cx.notify();
    }

    fn title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let opt = |id: &'static str, name: &'static str, on: bool| {
            div()
                .id(id)
                .size(px(24.))
                .rounded(px(6.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .when(on, |d| {
                    d.bg(t.accent_soft)
                        .border_1()
                        .border_color(t.accent.opacity(0.4))
                })
                .child(icon(name, 13., if on { t.accent } else { t.muted }))
        };
        div()
            .h(px(44.))
            .flex_none()
            .px(px(16.))
            .flex()
            .items_center()
            .gap(px(14.))
            .border_b_1()
            .border_color(t.glass_line)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(div().size(px(18.)).rounded(px(5.)).bg(linear_gradient(
                        180.,
                        linear_color_stop(rgb(0xFFC24D), 0.),
                        linear_color_stop(t.ember, 1.),
                    )))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Rackline"),
                    ),
            )
            .child(div().flex_1())
            .child(
                div()
                    .w(px(480.))
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .bg(t.panel)
                    .border_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(icon("search", 13., t.faint))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.5))
                            .text_color(t.faint)
                            .child("Search servers, commands, files…"),
                    )
                    .child(
                        div()
                            .px(px(5.))
                            .rounded(px(4.))
                            .border_1()
                            .border_color(t.glass_line)
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child("⌘K"),
                    ),
            )
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .gap(px(2.))
                    .p(px(2.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(t.glass_line)
                    .child(
                        opt("t-light", "sun", t.mode == Mode::Light).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                this.theme = Theme::light();
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        opt("t-dark", "moon", t.mode == Mode::Dark).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                this.theme = Theme::dark();
                                cx.notify();
                            },
                        )),
                    )
                    .child(opt("t-sys", "monitor", false)),
            )
            .child(
                div()
                    .h(px(26.))
                    .px(px(10.))
                    .rounded_full()
                    .bg(t.ok.opacity(0.1))
                    .border_1()
                    .border_color(t.ok.opacity(0.35))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(11.5))
                    .text_color(t.ok)
                    .child(icon("shield-check", 13., t.ok))
                    .child("Vault unlocked · locks in 14m"),
            )
    }

    fn rail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        div()
            .w(px(64.))
            .flex_none()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(6.))
            .py(px(14.))
            .border_r_1()
            .border_color(t.glass_line)
            .children(RAIL.iter().enumerate().map(|(i, name)| {
                let target = match i {
                    0 => Some(Screen::Rack),
                    1 => Some(Screen::Terminal),
                    2 => Some(Screen::Files),
                    _ => None,
                };
                let on =
                    target == Some(self.screen) || (i == 0 && self.screen == Screen::Dashboard);
                let alert = *name == "shield-half";
                div()
                    .id(SharedString::from(format!("nav-{i}")))
                    .relative()
                    .size(px(40.))
                    .rounded(px(11.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .when(on, |d| {
                        d.bg(t.accent_soft)
                            .border_1()
                            .border_color(t.accent.opacity(0.45))
                            .shadow(vec![BoxShadow {
                                color: t.accent.opacity(0.35),
                                offset: point(px(0.), px(0.)),
                                blur_radius: px(16.),
                                spread_radius: px(-4.),
                                inset: false,
                            }])
                    })
                    .hover(|d| d.bg(hsla(0., 0., 1., 0.04)))
                    .child(icon(name, 17., if on { t.accent } else { t.muted }))
                    .when(alert, |d| {
                        d.child(
                            div()
                                .absolute()
                                .top(px(8.))
                                .right(px(8.))
                                .size(px(6.))
                                .rounded_full()
                                .bg(t.danger),
                        )
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                        if let Some(s) = target {
                            this.go(s, w, cx);
                        }
                    }))
            }))
    }

    fn header(&self) -> impl IntoElement {
        let t = self.theme;
        let chip = |ic: &'static str, label: &'static str| {
            div()
                .h(px(26.))
                .px(px(10.))
                .rounded_full()
                .border_1()
                .border_color(t.glass_line)
                .flex()
                .items_center()
                .gap(px(6.))
                .font_family(MONO)
                .text_size(px(11.))
                .text_color(t.muted)
                .child(icon(ic, 12., t.muted))
                .child(label)
        };
        let fixable = self
            .fleet
            .iter()
            .filter(|u| u.status() == Severity::Critical)
            .map(|u| u.assessment.findings.len())
            .sum::<usize>()
            .min(9);
        div()
            .flex()
            .items_end()
            .gap(px(12.))
            .child(
                div()
                    .flex_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .mb(px(8.))
                            .text_size(px(10.))
                            .text_color(t.muted)
                            .child(led(t.ok, 6.))
                            .child("CHECKED OVER SSH 40 S AGO · NOTHING INSTALLED ON YOUR SERVERS"),
                    )
                    .child(
                        div()
                            .text_size(px(42.))
                            .line_height(px(42.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Your rack"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .p(px(3.))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t.glass_line)
                    .child(
                        div()
                            .h(px(26.))
                            .px(px(12.))
                            .rounded(px(7.))
                            .bg(t.accent_soft)
                            .border_1()
                            .border_color(t.accent.opacity(0.35))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(12.))
                            .text_color(t.ink)
                            .child(icon("server", 13., t.accent))
                            .child("Rack"),
                    )
                    .child(
                        div()
                            .h(px(26.))
                            .px(px(12.))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(12.))
                            .text_color(t.muted)
                            .child(icon("rows-3", 13., t.muted))
                            .child("Table"),
                    ),
            )
            .child(chip("arrow-down-wide-narrow", "riskiest on top"))
            .child(
                div()
                    .h(px(34.))
                    .px(px(16.))
                    .rounded(px(9.))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(rgb(0xFFC24D), 0.),
                        linear_color_stop(rgb(0xFF8A3D), 1.),
                    ))
                    .shadow(vec![BoxShadow {
                        color: rgb(0xFF8A3D).into(),
                        offset: point(px(0.), px(6.)),
                        blur_radius: px(20.),
                        spread_radius: px(-8.),
                        inset: false,
                    }])
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.accent_ink)
                    .child(format!("Fix {fixable} things safely"))
                    .child(
                        div()
                            .px(px(5.))
                            .rounded(px(4.))
                            .bg(hsla(0., 0., 0., 0.15))
                            .font_family(MONO)
                            .text_size(px(10.))
                            .child("⌘F"),
                    ),
            )
    }

    fn cabinet(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let top_u = 12u32;
        let mut u_cursor = top_u;
        let mut rows: Vec<AnyElement> = Vec::new();
        for (i, unit) in self.fleet.iter().enumerate() {
            let h = UNIT_H * unit.height_u as f32 + 6. * (unit.height_u as f32 - 1.);
            let label = format!("U{}", u_cursor + 1 - unit.height_u as u32);
            u_cursor -= unit.height_u as u32;
            let pulled = i == self.selected;
            rows.push(
                div()
                    .id(SharedString::from(format!("unit-{i}")))
                    .flex()
                    .items_center()
                    .h(px(h + 6.))
                    .child(rail(&t, h + 6., Some(label)))
                    .child(div().flex_1().min_w_0().child(faceplate(&t, unit, pulled)))
                    .child(rail(&t, h + 6., None))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, ev: &ClickEvent, w, cx| {
                        this.selected = i;
                        if ev.click_count() >= 2 {
                            this.go(Screen::Dashboard, w, cx);
                        }
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }
        for (k, text) in ["EMPTY · ⌘N TO RACK A SERVER", ""].into_iter().enumerate() {
            let label = format!("U{}", u_cursor - k as u32);
            rows.push(
                div()
                    .flex()
                    .items_center()
                    .h(px(36.))
                    .child(rail(&t, 36., Some(label)))
                    .child(div().flex_1().min_w_0().child(blank_panel(&t, text)))
                    .child(rail(&t, 36., None))
                    .into_any_element(),
            );
        }

        let need_you = self
            .fleet
            .iter()
            .filter(|u| u.status() == Severity::Critical || !u.facts.failed_units.is_empty())
            .count();
        let updates: u32 = self
            .fleet
            .iter()
            .filter_map(|u| u.facts.updates_pending)
            .sum();
        let certs = self
            .fleet
            .iter()
            .filter(|u| u.facts.cert_days_left.is_some_and(|d| d < 0))
            .count();
        let no_backup = self
            .fleet
            .iter()
            .filter(|u| matches!(u.facts.backups, Backups::None | Backups::SameAccount))
            .count();
        let seg = |n: String, col: Hsla, label: &'static str| {
            div()
                .flex()
                .items_baseline()
                .gap(px(6.))
                .px(px(9.))
                .py(px(3.))
                .rounded(px(4.))
                .bg(hsla(0., 0., 0., 0.55))
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(col)
                        .child(n),
                )
                .child(
                    div()
                        .text_size(px(9.))
                        .text_color(rgb(0x7B868B))
                        .child(label),
                )
        };

        div()
            .w(px(796.))
            .flex_none()
            .p(px(10.))
            .rounded(px(14.))
            .bg(linear_gradient(
                180.,
                linear_color_stop(rgb(0x1C2023), 0.),
                linear_color_stop(rgb(0x0D0F11), 1.),
            ))
            .border_1()
            .border_color(hsla(0., 0., 1., 0.09))
            .shadow(vec![BoxShadow {
                color: hsla(0., 0., 0., 1.),
                offset: point(px(0.), px(40.)),
                blur_radius: px(80.),
                spread_radius: px(-30.),
                inset: false,
            }])
            .child(
                div()
                    .h(px(34.))
                    .mb(px(8.))
                    .px(px(14.))
                    .rounded(px(7.))
                    .bg(t.steel_hi)
                    .border_1()
                    .border_color(hsla(0., 0., 1., 0.07))
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .px(px(8.))
                            .py(px(3.))
                            .rounded(px(4.))
                            .bg(rgb(0x0B0D0E))
                            .border_1()
                            .border_color(hsla(0., 0., 1., 0.08))
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(rgb(0x9AA4A8))
                            .child("RACKLINE · RACK 01"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(rgb(0x7B868B))
                            .child(format!(
                                "{} servers · agentless · read-only checks",
                                self.fleet.len()
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(5.))
                            .child(led(t.danger, 7.))
                            .child(led(t.warn, 7.))
                            .child(led(t.ok, 7.)),
                    ),
            )
            .child(
                div()
                    .py(px(4.))
                    .rounded(px(6.))
                    .bg(rgb(0x060708))
                    .children(rows),
            )
            .child(
                div()
                    .h(px(40.))
                    .mt(px(8.))
                    .px(px(14.))
                    .rounded(px(7.))
                    .bg(t.steel)
                    .border_1()
                    .border_color(hsla(0., 0., 1., 0.07))
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .child(icon("plug-zap", 14., rgb(0x7B868B).into()))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(9.))
                            .text_color(rgb(0x7B868B))
                            .child("FLEET"),
                    )
                    .child(seg(need_you.to_string(), t.danger, "NEED YOU"))
                    .child(seg(updates.to_string(), t.warn, "UPDATES"))
                    .child(seg(certs.to_string(), t.danger, "CERT EXPIRED"))
                    .child(seg(no_backup.to_string(), t.warn, "BACKUP RISK")),
            )
    }

    fn inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let col = sev_color(&t, u.status());
        let kv = |k: &'static str, v: String, c: Hsla| {
            div()
                .h(px(30.))
                .flex()
                .items_center()
                .justify_between()
                .border_t_1()
                .border_color(t.glass_line)
                .gap(px(12.))
                .child(
                    div()
                        .flex_none()
                        .text_size(px(12.))
                        .text_color(t.muted)
                        .child(k),
                )
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .font_family(MONO)
                        .text_size(px(11.5))
                        .text_color(c)
                        .child(v),
                )
        };
        let cert = match u.facts.cert_days_left {
            Some(d) if d < 0 => (format!("expired {} days ago", -d), t.danger),
            Some(d) if d < 14 => (format!("{d} days left"), t.warn),
            Some(d) => (format!("{d} days left"), t.muted),
            None => ("none".into(), t.faint),
        };
        let ports: Vec<String> = u
            .facts
            .open_ports
            .iter()
            .filter(|p| p.public)
            .map(|p| p.port.to_string())
            .collect();
        let backups = match u.facts.backups {
            Backups::None => ("none".to_string(), t.danger),
            Backups::SameAccount => ("same account".to_string(), t.warn),
            Backups::OffSite => ("off-site ✓".to_string(), t.ok),
            Backups::NotNeeded => ("no databases".to_string(), t.faint),
            Backups::Unknown => ("unknown".to_string(), t.faint),
        };
        let action = |ic: &'static str, c: Hsla, title: &'static str, sub: String| {
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(12.))
                .py(px(10.))
                .rounded(px(11.))
                .bg(hsla(0., 0., 1., 0.03))
                .border_1()
                .border_color(t.glass_line)
                .child(
                    div()
                        .size(px(28.))
                        .rounded(px(8.))
                        .bg(c.opacity(0.12))
                        .border_1()
                        .border_color(c.opacity(0.3))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ic, 15., c)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.ink)
                                .child(title),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.faint)
                                .truncate()
                                .child(sub),
                        ),
                )
        };
        let sec_updates: u32 = self
            .fleet
            .iter()
            .filter_map(|u| u.facts.security_updates)
            .sum();

        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(10.))
            .child(
                div()
                    .px(px(16.))
                    .pt(px(14.))
                    .pb(px(8.))
                    .rounded(px(16.))
                    .bg(hsla(0., 0., 1., 0.025))
                    .border_1()
                    .border_color(col.opacity(0.35))
                    .child(div().text_size(px(9.5)).text_color(col).child(format!(
                        "PULLED OUT · {}",
                        u.server.label.clone().unwrap_or_else(|| u.server.host.clone())
                    )))
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .gap(px(10.))
                            .mt(px(6.))
                            .mb(px(10.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(22.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child(u.server.name.clone()),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(24.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(col)
                                    .child(u.assessment.score.to_string()),
                            ),
                    )
                    .child(kv(
                        "Worst problem",
                        match &u.scan {
                            fleet::Scan::Pending => "scanning…".into(),
                            fleet::Scan::Failed(_) => "could not connect".into(),
                            _ => u
                                .assessment
                                .worst()
                                .map(|f| f.detail.clone())
                                .unwrap_or("Nothing to fix".into()),
                        },
                        col,
                    ))
                    .child(kv("TLS cert", cert.0, cert.1))
                    .child(kv(
                        "Open to internet",
                        if ports.is_empty() {
                            "none".into()
                        } else {
                            ports.join(", ")
                        },
                        t.muted,
                    ))
                    .child(kv("Backups", backups.0, backups.1))
                    .child(kv(
                        "Updates",
                        format!(
                            "{} · {} security",
                            u.facts.updates_pending.unwrap_or(0),
                            u.facts.security_updates.unwrap_or(0)
                        ),
                        t.muted,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .pt(px(10.))
                            .pb(px(6.))
                            .child(
                                div()
                                    .id("open-server")
                                    .h(px(28.))
                                    .px(px(12.))
                                    .rounded(px(7.))
                                    .bg(hsla(0., 0., 1., 0.06))
                                    .border_1()
                                    .border_color(t.glass_line)
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.))
                                    .text_color(t.ink)
                                    .cursor_pointer()
                                    .child("Open server")
                                    .on_click(cx.listener(|this, _: &ClickEvent, w, cx| {
                                        this.go(Screen::Dashboard, w, cx)
                                    })),
                            )
                            .child(
                                div()
                                    .id("open-terminal")
                                    .h(px(28.))
                                    .px(px(12.))
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.))
                                    .text_color(t.muted)
                                    .cursor_pointer()
                                    .hover(|d| d.text_color(t.ink))
                                    .child("Terminal")
                                    .on_click(cx.listener(|this, _: &ClickEvent, w, cx| {
                                        this.go(Screen::Terminal, w, cx)
                                    })),
                            ),
                    ),
            )
            .child(action(
                "package-check",
                t.warn,
                "Apply security updates",
                format!("{sec_updates} waiting · one box at a time"),
            ))
            .child(action(
                "key-round",
                t.danger,
                "Revoke a key everywhere",
                "see who can still get in".into(),
            ))
            .child(action(
                "database-backup",
                rgb(0x6CC4FF).into(),
                "Audit backups, read-only",
                "find databases with no backup".into(),
            ))
    }
}

impl Render for Rackline {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let page: AnyElement = match self.screen {
            Screen::Rack => div()
                .flex()
                .flex_col()
                .gap(px(14.))
                .child(self.header())
                .child(
                    div()
                        .flex()
                        .gap(px(20.))
                        .items_start()
                        .child(self.cabinet(cx))
                        .child(self.inspector(cx)),
                )
                .into_any_element(),
            Screen::Dashboard => self.dashboard(cx).into_any_element(),
            Screen::Terminal => self.terminal(window, cx).into_any_element(),
            Screen::Files => self.files_screen(cx).into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.void)
            .font_family(SANS)
            .text_color(t.ink)
            .child(self.title_bar(cx))
            .child(
                div().flex_1().flex().min_h_0().child(self.rail(cx)).child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .px(px(24.))
                        .pt(px(20.))
                        .pb(px(18.))
                        .flex()
                        .flex_col()
                        .child(page),
                ),
            )
    }
}

fn main() {
    gpui_kit::application()
        .with_assets(assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            let fonts = assets::FONTS.iter().map(|b| Cow::Borrowed(*b)).collect();
            cx.text_system()
                .add_fonts(fonts)
                .expect("bundled fonts load");

            let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Rackline".into()),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(14.), px(14.))),
                }),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, |_, cx| cx.new(Rackline::new)).expect("open window");
        });
}
