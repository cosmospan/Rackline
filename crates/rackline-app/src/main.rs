//! Rackline: a native, agentless VPS manager.

mod assets;
mod fleet;
mod live;
mod rack;
mod screens;
mod server;
mod term;
mod theme;

use std::borrow::Cow;
use std::collections::HashMap;

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::{Backups, Severity};

use fleet::Unit;
use rack::{faceplate, led, sev_color, RACK_U};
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

/// The user's initials for the rail avatar, from the login name.
fn initials() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let mut parts = user
        .split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty());
    let a = parts.next().and_then(|p| p.chars().next());
    let b = parts.next().and_then(|p| p.chars().next());
    match (a, b) {
        (Some(a), Some(b)) => format!("{a}{b}").to_uppercase(),
        (Some(_), None) => user.chars().take(2).collect::<String>().to_uppercase(),
        _ => "ME".into(),
    }
}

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
                self.open_files(ix, cx);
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
            .bg(linear_gradient(
                180.,
                linear_color_stop(hsla(0., 0., 1., 0.02), 0.),
                linear_color_stop(hsla(0., 0., 1., 0.), 1.),
            ))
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
                    .border_1()
                    .border_color(hsla(0., 0., 0., 0.))
                    .when(on, |d| {
                        d.bg(linear_gradient(
                            0.,
                            linear_color_stop(rack::c(0xFF963C).opacity(0.30), 0.),
                            linear_color_stop(rack::c(0xFFB224).opacity(0.06), 0.8),
                        ))
                        .border_color(rack::c(0xFFBE5A).opacity(0.35))
                        .shadow(vec![
                            BoxShadow {
                                color: hsla(0., 0., 1., 0.12),
                                offset: point(px(0.), px(1.)),
                                blur_radius: px(0.),
                                spread_radius: px(0.),
                                inset: true,
                            },
                            BoxShadow {
                                color: rack::c(0xFF8A3D).opacity(0.6),
                                offset: point(px(0.), px(0.)),
                                blur_radius: px(18.),
                                spread_radius: px(-4.),
                                inset: false,
                            },
                        ])
                        .child(
                            div()
                                .absolute()
                                .left(px(-12.))
                                .top(px(10.))
                                .bottom(px(10.))
                                .w(px(3.))
                                .rounded_r(px(3.))
                                .bg(linear_gradient(
                                    180.,
                                    linear_color_stop(rack::c(0xFFD27A), 0.),
                                    linear_color_stop(rack::c(0xFF6A3D), 1.),
                                ))
                                .shadow(vec![BoxShadow {
                                    color: rack::c(0xFF8A3D),
                                    offset: point(px(0.), px(0.)),
                                    blur_radius: px(10.),
                                    spread_radius: px(0.),
                                    inset: false,
                                }]),
                        )
                    })
                    .hover(|d| d.bg(hsla(0., 0., 1., 0.04)))
                    .child(icon(
                        name,
                        18.,
                        if on { rack::c(0xFFD27A) } else { t.muted },
                    ))
                    .when(alert, |d| {
                        d.child(
                            div()
                                .absolute()
                                .top(px(7.))
                                .right(px(7.))
                                .size(px(7.))
                                .rounded_full()
                                .bg(rack::c(0xFF6369))
                                .border_2()
                                .border_color(t.void)
                                .shadow(vec![BoxShadow {
                                    color: rack::c(0xFF6369),
                                    offset: point(px(0.), px(0.)),
                                    blur_radius: px(8.),
                                    spread_radius: px(0.),
                                    inset: false,
                                }]),
                        )
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                        if let Some(s) = target {
                            this.go(s, w, cx);
                        }
                    }))
            }))
            .child(
                div()
                    .mt_auto()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(10.))
                    // Vault auto-lock: 14 of 15 minutes left.
                    .child(
                        div()
                            .relative()
                            .size(px(34.))
                            .child(
                                server::ring(
                                    14. / 15.,
                                    rack::c(0x3DD68C),
                                    rack::c(0x3DD68C),
                                    hsla(0., 0., if t.mode == Mode::Dark { 1. } else { 0. }, 0.07),
                                    3.,
                                )
                                .size_full(),
                            )
                            .child(
                                div()
                                    .absolute()
                                    .inset_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .font_family(MONO)
                                    .text_size(px(9.5))
                                    .text_color(t.ink)
                                    .child("14m"),
                            ),
                    )
                    .child(
                        div()
                            .size(px(34.))
                            .rounded(px(11.))
                            .bg(if t.mode == Mode::Dark {
                                linear_gradient(
                                    135.,
                                    linear_color_stop(rack::c(0x2A2F33), 0.),
                                    linear_color_stop(rack::c(0x14171A), 1.),
                                )
                            } else {
                                linear_gradient(
                                    135.,
                                    linear_color_stop(rack::c(0xFFFFFF), 0.),
                                    linear_color_stop(rack::c(0xEFECE5), 1.),
                                )
                            })
                            .border_1()
                            .border_color(hsla(0., 0., 0.5, 0.2))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(initials()),
                    ),
            )
    }

    fn header(&self) -> impl IntoElement {
        let t = self.theme;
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
            .child(
                div()
                    .h(px(34.))
                    .px(px(12.))
                    .rounded(px(9.))
                    .border_1()
                    .border_color(t.glass_line)
                    .bg(hsla(0., 0., 0., 0.25))
                    .flex()
                    .items_center()
                    .gap(px(7.))
                    .text_size(px(12.))
                    .text_color(t.muted)
                    .child(icon("arrow-down-wide-narrow", 13., t.muted))
                    .child("Riskiest on top")
                    .child(icon("chevron-down", 12., t.faint)),
            )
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

    /// Top rack unit number of each server, counting down from the top.
    fn u_positions(&self) -> Vec<u32> {
        let mut top = 0u32;
        self.fleet
            .iter()
            .map(|u| {
                let at = top;
                top += u.height_u as u32;
                at
            })
            .collect()
    }

    fn cabinet(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let tops = self.u_positions();
        let used: u32 = self.fleet.iter().map(|u| u.height_u as u32).sum();
        let mut slots: Vec<AnyElement> = Vec::new();
        // Empty slots and blanking panels first, so a pulled-out server draws over them.
        if used < RACK_U {
            slots.push(rack::open_slot(used, RACK_U - used).into_any_element());
            for k in used + 1..RACK_U {
                slots.push(rack::blank(k, k == RACK_U - 1).into_any_element());
            }
        }
        let mut pulled_el = None;
        for (i, unit) in self.fleet.iter().enumerate() {
            let pulled = i == self.selected;
            let el = rack::slot(tops[i], unit.height_u as u32, pulled)
                .id(SharedString::from(format!("unit-{i}")))
                .cursor_pointer()
                .child(faceplate(unit, pulled))
                .on_click(cx.listener(move |this, ev: &ClickEvent, w, cx| {
                    this.selected = i;
                    if ev.click_count() >= 2 {
                        this.go(Screen::Dashboard, w, cx);
                    }
                    cx.notify();
                }))
                .into_any_element();
            if pulled {
                pulled_el = Some(el);
            } else {
                slots.push(el);
            }
        }
        slots.extend(pulled_el);

        let count = |f: &dyn Fn(&fleet::Unit) -> bool| self.fleet.iter().filter(|u| f(u)).count();
        let need_you =
            count(&|u| u.status() == Severity::Critical || !u.facts.failed_units.is_empty());
        let updates: u32 = self
            .fleet
            .iter()
            .filter_map(|u| u.facts.updates_pending)
            .sum();
        let certs = count(&|u| u.facts.cert_days_left.is_some_and(|d| d < 0));
        let no_backup = count(&|u| u.facts.backups == Backups::None);
        let odd_login = count(&|u| {
            u.facts
                .last_login
                .as_ref()
                .is_some_and(|l| l.user == "root")
        });
        let red: Hsla = rgb(0xFF6369).into();
        let amber: Hsla = rgb(0xFFB224).into();
        let segs = vec![
            rack::pdu_seg(need_you, red, "NEED YOU"),
            rack::pdu_seg(updates as usize, amber, "UPDATES"),
            rack::pdu_seg(certs, red, "CERT EXPIRED"),
            rack::pdu_seg(no_backup, red, "NO BACKUP"),
            rack::pdu_seg(odd_login, amber, "ODD LOGIN"),
        ];

        // "6 servers · 3 providers · 4 regions · 10U", from the plate labels.
        let mut providers = std::collections::BTreeSet::new();
        let mut regions = std::collections::BTreeSet::new();
        for u in &self.fleet {
            if let Some(l) = &u.server.label {
                let mut parts = l.split(" · ");
                if let Some(p) = parts.next() {
                    providers.insert(p.to_string());
                }
                if let Some(r) = parts.next() {
                    regions.insert(r.to_string());
                }
            }
        }
        let n = self.fleet.len();
        let mut meta = format!("{n} server{}", if n == 1 { "" } else { "s" });
        if providers.is_empty() {
            meta.push_str(" · from ~/.ssh/config · read-only checks");
        } else {
            meta.push_str(&format!(
                " · {} providers · {} regions",
                providers.len(),
                regions.len()
            ));
        }
        meta.push_str(&format!(" · {}U", RACK_U.max(used)));
        let _ = t;

        rack::cabinet(
            rack::cap(meta),
            rack::bay(slots),
            rack::pdu(icon("plug-zap", 13., rgb(0x7B868B).into()), segs),
        )
    }

    fn inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let col = sev_color(&t, u.status());
        let u_no = RACK_U.max(1) - self.u_positions()[self.selected];
        let soft_red: Hsla = rgb(0xFF9A9E).into();
        let kv = |k: &'static str, v: String, c: Hsla| {
            div()
                .h(px(30.))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.))
                .border_t_1()
                .border_color(t.glass_line)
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
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(11.))
                        .text_color(c)
                        .child(v),
                )
        };
        let failed = match &u.scan {
            fleet::Scan::Failed(why) => Some(why.clone()),
            _ => None,
        };
        let cert = match u.facts.cert_days_left {
            Some(d) if d < 0 => (format!("expired {} days ago", -d), t.danger),
            Some(d) if d < 14 => (format!("{d} days left"), t.warn),
            Some(d) => (format!("{d} days left"), t.muted),
            None => ("none".into(), t.faint),
        };
        let login = match &u.facts.last_login {
            Some(l) => (
                format!("{} · {}h · {}", l.user, l.hours_ago, l.from),
                if l.user == "root" { t.warn } else { t.muted },
            ),
            None => ("unknown".into(), t.faint),
        };
        let public: Vec<&rackline_core::OpenPort> =
            u.facts.open_ports.iter().filter(|p| p.public).collect();
        let risky: Vec<String> = public
            .iter()
            .filter(|p| ![22, 80, 443].contains(&p.port))
            .map(|p| p.port.to_string())
            .collect();
        let ports = if !risky.is_empty() {
            (format!("{} public", risky.join(", ")), soft_red)
        } else if !public.is_empty() {
            (
                public
                    .iter()
                    .map(|p| p.port.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                t.muted,
            )
        } else {
            ("none".into(), t.faint)
        };
        let backups = match u.facts.backups {
            Backups::None => ("none".to_string(), t.danger),
            Backups::SameAccount => ("same account".to_string(), t.warn),
            Backups::OffSite => ("off-site".to_string(), t.ok),
            Backups::NotNeeded => ("no databases".to_string(), t.faint),
            Backups::Unknown => ("unknown".to_string(), t.faint),
        };
        let sec = u.facts.security_updates.unwrap_or(0);
        let updates = (
            format!("{} · {sec} security", u.facts.updates_pending.unwrap_or(0)),
            if sec > 0 { t.warn } else { t.muted },
        );
        let action = |ic: &'static str, c: Hsla, title: String, sub: String| {
            div()
                .h(px(50.))
                .flex()
                .items_center()
                .gap(px(12.))
                .px(px(12.))
                .rounded(px(12.))
                .bg(hsla(0., 0., 1., 0.03))
                .border_1()
                .border_color(t.glass_line)
                .hover(|d| d.bg(hsla(0., 0., 1., 0.05)))
                .child(
                    div()
                        .flex_none()
                        .size(px(30.))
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
                                .mt(px(2.))
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.faint)
                                .truncate()
                                .child(sub),
                        ),
                )
                .child(icon("chevron-right", 14., t.muted.opacity(0.5)))
        };
        let legend = |mark: Div, name: &'static str, what: &'static str| {
            div()
                .h(px(18.))
                .flex()
                .items_center()
                .gap(px(8.))
                .text_size(px(11.5))
                .child(div().w(px(14.)).flex().justify_center().child(mark))
                .child(div().w(px(86.)).text_color(t.ink).child(name))
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(10.))
                        .text_color(t.faint)
                        .child(what),
                )
        };
        let lamp = |hex: u32, w: f32, h: f32, r: f32| {
            let c: Hsla = rgb(hex).into();
            div()
                .w(px(w))
                .h(px(h))
                .rounded(px(r))
                .bg(c)
                .shadow(vec![BoxShadow {
                    color: c,
                    offset: point(px(0.), px(0.)),
                    blur_radius: px(6.),
                    spread_radius: px(0.),
                    inset: false,
                }])
        };
        let sec_updates: u32 = self
            .fleet
            .iter()
            .filter_map(|u| u.facts.security_updates)
            .sum();
        let no_backup = self
            .fleet
            .iter()
            .filter(|u| u.facts.backups == Backups::None)
            .count();
        let card = |border: Hsla| {
            div()
                .rounded(px(14.))
                .bg(linear_gradient(
                    180.,
                    linear_color_stop(hsla(0., 0., 1., 0.045), 0.),
                    linear_color_stop(hsla(0., 0., 1., 0.012), 1.),
                ))
                .border_1()
                .border_color(border)
                .shadow(vec![BoxShadow {
                    color: hsla(0., 0., 0., 0.9),
                    offset: point(px(0.), px(24.)),
                    blur_radius: px(48.),
                    spread_radius: px(-24.),
                    inset: false,
                }])
        };

        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(10.))
            .child(
                card(col.opacity(0.35))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(col.opacity(0.07), 0.),
                        linear_color_stop(hsla(0., 0., 1., 0.012), 0.4),
                    ))
                    .px(px(16.))
                    .pt(px(14.))
                    .pb(px(6.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if u.status() == Severity::Critical {
                                        soft_red
                                    } else {
                                        col
                                    })
                                    .child(format!("PULLED OUT · U{u_no}")),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(9.5))
                                    .text_color(t.faint)
                                    .child(
                                        u.server
                                            .label
                                            .clone()
                                            .unwrap_or_else(|| u.server.host.clone()),
                                    ),
                            ),
                    )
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
                                    .min_w_0()
                                    .truncate()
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
                                    .child(match u.scan {
                                        fleet::Scan::Pending | fleet::Scan::Failed(_) => {
                                            "--".to_string()
                                        }
                                        _ => u.assessment.score.to_string(),
                                    }),
                            ),
                    )
                    .when_some(failed, |d, why| d.child(kv("Connection", why, t.danger)))
                    .when(u.scan == fleet::Scan::Pending, |d| {
                        d.child(kv("Connection", "scanning, read-only".into(), t.muted))
                    })
                    .child(kv("TLS cert", cert.0, cert.1))
                    .child(kv("Last login", login.0, login.1))
                    .child(kv("Open ports", ports.0, ports.1))
                    .child(kv("Backups", backups.0, backups.1))
                    .child(kv("Updates", updates.0, updates.1))
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .pt(px(10.))
                            .pb(px(9.))
                            .border_t_1()
                            .border_color(t.glass_line)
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
                t.accent,
                format!("Apply {sec_updates} security updates"),
                "one box at a time · auto-rollback".into(),
            ))
            .child(action(
                "key-round",
                t.danger,
                "Revoke a key everywhere".into(),
                "see who can still get in".into(),
            ))
            .child(action(
                "database-backup",
                rgb(0x6CC4FF).into(),
                "Audit backups, read-only".into(),
                if no_backup == 0 {
                    "find databases with no backup".into()
                } else {
                    format!(
                        "{no_backup} server{} with no backup job",
                        if no_backup == 1 { "" } else { "s" }
                    )
                },
            ))
            .child(
                card(t.glass_line)
                    .flex_1()
                    .px(px(16.))
                    .py(px(11.))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .mb(px(6.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.muted)
                                    .child("READING THE FRONT PANEL"),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(9.5))
                                    .text_color(t.faint)
                                    .child("click a box to pull it out"),
                            ),
                    )
                    .child(legend(
                        lamp(0x3DD68C, 7., 7., 3.5),
                        "Power ring",
                        "health: ok · warn · down",
                    ))
                    .child(legend(
                        lamp(0x6CC4FF, 7., 7., 2.),
                        "Locate",
                        "blue = selected box",
                    ))
                    .child(legend(
                        lamp(0xFFB224, 7., 7., 3.5),
                        "Drive LEDs",
                        "activity · fault",
                    ))
                    .child(legend(
                        lamp(0x3DD68C, 12., 4., 1.),
                        "Meters",
                        "CPU · disk · RAM, 10% a bar",
                    ))
                    .child(legend(
                        lamp(0xFF6369, 7., 7., 2.),
                        "Red port",
                        "open to the internet",
                    )),
            )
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
        let with_sidebar = self.screen != Screen::Rack;
        let (pad_x, pad_t, pad_b) = if with_sidebar {
            (26., 22., 20.)
        } else {
            (24., 22., 18.)
        };
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.void)
            .font_family(SANS)
            .text_color(t.ink)
            .overflow_hidden()
            // The warm light from the design: an amber bloom up top, a cool one low right.
            .when(t.mode == Mode::Dark, |d| {
                d.child(
                    server::bloom(rack::c(0xFF8A3D).opacity(0.16), 760.)
                        .left(px(560.))
                        .top(px(-260.)),
                )
                .child(
                    server::bloom(rack::c(0xFF8A3D).opacity(0.08), 500.)
                        .left(px(-260.))
                        .top(px(320.)),
                )
                .child(
                    server::bloom(rack::c(0x6CC4FF).opacity(0.06), 520.)
                        .right(px(-200.))
                        .bottom(px(-200.)),
                )
            })
            .child(self.title_bar(cx))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .min_h_0()
                    .child(self.rail(cx))
                    .when(with_sidebar, |d| d.child(self.rack_sidebar(cx)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(pad_x))
                            .pt(px(pad_t))
                            .pb(px(pad_b))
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
