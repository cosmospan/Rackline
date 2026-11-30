//! Rackline: a native, agentless VPS manager.

// No console window behind the app in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
mod agentcore;
mod assets;
mod backups;
mod field;
mod fleet;
mod gate;
mod harden;
mod hints;
mod keys;
mod live;
mod pins;
mod providers;
mod rack;
mod screens;
mod security;
mod server;
mod settings;
mod store;
mod table;
mod term;
mod theme;
mod tunnels;
mod workspace;

use std::borrow::Cow;
use std::collections::HashMap;

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::{Backups, Severity};

use fleet::Unit;
use rack::{faceplate, led, sev_color, RACK_U};
use store::ThemePref;
use theme::{Mode, Theme, MONO, SANS};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Screen {
    Rack,
    Dashboard,
    Terminal,
    Files,
    Security,
    Pins,
    Backups,
    Keys,
    Agent,
    Settings,
}

pub struct Rackline {
    theme: Theme,
    fleet: Vec<Unit>,
    selected: usize,
    screen: Screen,
    live: HashMap<usize, live::Live>,
    term_focus: FocusHandle,
    /// Holds focus when nothing else does, so app shortcuts still reach us.
    root_focus: FocusHandle,
    /// Columns and rows that fit the terminal panel.
    term_size: (usize, usize),
    /// Width of one terminal cell, measured from the font.
    cell_w: f32,
    phase: gate::Phase,
    /// The unlocked vault's key. `None` while locked, and in the demo.
    session: Option<std::sync::Arc<rackline_vault::Session>>,
    data: store::VaultData,
    fields: HashMap<field::FieldId, field::Field>,
    welcome: Option<gate::Welcome>,
    unlocking: bool,
    unlock_err: Option<String>,
    failed_unlocks: u32,
    locked_at: Option<String>,
    last_active: std::time::Instant,
    /// Bumped on lock so background tasks from before then stop.
    epoch: u64,
    /// One-line message shown at the bottom of the window.
    toast: Option<String>,
    /// The OS light/dark setting, for "Match system".
    system_mode: Mode,
    /// When the last read-only scan finished.
    last_scan: Option<std::time::Instant>,
    /// Racking a new server, step by step.
    add: Option<pins::AddFlow>,
    /// A change being applied, and the commands shown before it runs.
    job: Option<pins::Job>,
    preview: Option<pins::Preview>,
    /// Pins picked on the Set the pins screen, and for which server.
    pin_sel: std::collections::HashSet<harden::Pin>,
    pin_for: Option<usize>,
    /// Host key alerts you chose to keep blocked, for this session.
    hk_dismissed: std::collections::HashSet<usize>,
    /// Server whose "Trust new key" was clicked once and waits for the second click.
    hk_confirm: Option<usize>,
    /// What you typed to sign in, per server, kept in memory until the vault locks.
    creds: HashMap<usize, rackline_ssh::Creds>,
    /// The sign-in card shows the password form instead of the key form.
    auth_pw: bool,
    /// Who can log in, per server, and the key picked on the Keys screen.
    keys: HashMap<usize, keys::KeyScan>,
    key_sel: Option<String>,
    /// Backups from the last revoke, for one-click undo.
    revoked: Vec<(usize, String)>,
    /// The backup audit, per server, and when it last ran.
    backups: HashMap<usize, backups::BackupScan>,
    backups_at: Option<std::time::Instant>,
    /// Settings page in view, and the password change state.
    settings_tab: settings::SettingsTab,
    pw_msg: Option<(bool, String)>,
    pw_busy: bool,
    /// The AI agent seat, its setup form and the form's message.
    agent: Option<agent::AgentRun>,
    agent_setup: bool,
    agent_msg: Option<String>,
    /// The result of the last Test on the agent setup screen.
    agent_test: Option<Result<String, String>>,
    agent_testing: bool,
    /// "Other endpoint" is picked on the agent setup screen.
    agent_other: bool,
    /// Subscription CLIs found on this computer, read when setup opens.
    agent_clis: Option<Vec<(providers::Cli, providers::Status)>>,
    /// Open `ssh -L` tunnels, and suggestion-bar hints you dismissed.
    tunnels: Vec<tunnels::Tunnel>,
    tunnel_msg: Option<String>,
    hint_dismissed: Vec<String>,
    /// The suggestion bar was showing last frame; the terminal leaves room.
    hint_up: bool,
    /// Rack or table on the servers screen; `None` follows the look.
    rack_view: Option<bool>,
    /// Server groups folded shut in the Clean sidebar.
    collapsed: std::collections::HashSet<&'static str>,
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
        use field::{Field, FieldId as F};
        let demo = std::env::var("RACKLINE_DEMO").is_ok_and(|v| v == "1");
        let phase = if demo {
            gate::Phase::Open
        } else if store::vault_exists() {
            gate::Phase::Locked
        } else {
            gate::Phase::Welcome
        };
        let mut fields = HashMap::new();
        for (id, ph, masked) in [
            (F::Unlock, "Type your master password", true),
            (F::OldPassword, "Your current master password", true),
            (F::NewPassword, "At least 12 characters", true),
            (F::ConfirmPassword, "The same again", true),
            (F::ImportFilter, "Filter hosts", false),
            (F::RackFilter, "Filter servers", false),
            (
                F::AgentAsk,
                "Ask a follow-up, or say \u{201c}stop\u{201d}…",
                false,
            ),
            (F::AgentKey, "API key", true),
            (F::AgentModel, "Model name", false),
            (F::AgentEndpoint, "https://…", false),
            (F::AgentFind, "Search providers", false),
            (F::AddHost, "203.0.113.42", false),
            (F::AddUser, "root", false),
            (F::AddName, "new-server", false),
            (F::TunnelLocal, "5432", false),
            (F::TunnelRemote, "localhost:5432", false),
            (F::AuthUser, "unchanged", false),
            (F::AuthKey, "~/.ssh/id_ed25519", false),
            (F::AuthPassphrase, "Passphrase, if the key has one", true),
            (F::AuthPassword, "Password for this server", true),
        ] {
            fields.insert(id, Field::new(cx, ph, masked));
        }
        let mut this = Self {
            theme,
            fleet: if demo { fleet::demo() } else { vec![] },
            selected: 0,
            screen: Screen::Rack,
            live: HashMap::new(),
            term_focus: cx.focus_handle(),
            root_focus: cx.focus_handle(),
            term_size: (100, 30),
            cell_w: 0.,
            welcome: (phase == gate::Phase::Welcome).then(gate::Welcome::scan),
            phase,
            session: None,
            data: store::VaultData::default(),
            fields,
            unlocking: false,
            unlock_err: None,
            failed_unlocks: 0,
            locked_at: None,
            last_active: std::time::Instant::now(),
            epoch: 0,
            toast: None,
            system_mode: Mode::Dark,
            last_scan: None,
            add: None,
            job: None,
            preview: None,
            pin_sel: Default::default(),
            pin_for: None,
            hk_dismissed: Default::default(),
            hk_confirm: None,
            creds: HashMap::new(),
            auth_pw: false,
            keys: HashMap::new(),
            key_sel: None,
            revoked: vec![],
            backups: HashMap::new(),
            backups_at: None,
            settings_tab: Default::default(),
            pw_msg: None,
            pw_busy: false,
            agent: None,
            agent_setup: false,
            agent_msg: None,
            agent_test: None,
            agent_testing: false,
            agent_other: false,
            agent_clis: None,
            tunnels: vec![],
            tunnel_msg: None,
            hint_dismissed: vec![],
            hint_up: false,
            rack_view: None,
            collapsed: Default::default(),
        };
        Self::start_autolock(cx);
        // Scan every real server once, read-only, in the background.
        for ix in 0..this.fleet.len() {
            this.ensure_live(ix, cx);
        }
        if let Ok(s) = std::env::var("RACKLINE_SCREEN") {
            this.screen = match s.as_str() {
                "dashboard" => Screen::Dashboard,
                "terminal" => Screen::Terminal,
                "files" => Screen::Files,
                "security" => Screen::Security,
                "pins" => Screen::Pins,
                "backups" => Screen::Backups,
                "keys" => Screen::Keys,
                "agent" => Screen::Agent,
                "settings" => Screen::Settings,
                _ => Screen::Rack,
            };
        }
        if let Ok(name) = std::env::var("RACKLINE_SELECT") {
            if let Some(i) = this.fleet.iter().position(|u| u.server.name == name) {
                this.selected = i;
            }
        }
        if mode.as_deref() == Some("light") {
            this.data.settings.theme = ThemePref::Light;
        }
        if std::env::var("RACKLINE_LOOK").is_ok_and(|v| v == "rack") {
            this.data.settings.look = store::Look::Rack;
        }
        this.apply_settings();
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
            _ => {}
        }
        cx.notify();
    }

    fn title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let pref = self.data.settings.theme;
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
            // Room for the macOS close, minimise and zoom buttons.
            .when(cfg!(target_os = "macos"), |d| d.pl(px(84.)))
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
                    .child(img("brand/app-64.png").size(px(22.)).flex_none())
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
                        opt("t-light", "sun", pref == ThemePref::Light).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| this.set_theme(ThemePref::Light, cx),
                        )),
                    )
                    .child(
                        opt("t-dark", "moon", pref == ThemePref::Dark).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| this.set_theme(ThemePref::Dark, cx),
                        )),
                    )
                    .child(opt("t-sys", "monitor", pref == ThemePref::System).on_click(
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.set_theme(ThemePref::System, cx)
                        }),
                    )),
            )
            .child(if self.session.is_some() {
                div()
                    .id("vault-pill")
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
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.lock(cx)))
                    .child(icon("shield-check", 13., t.ok))
                    .child(format!("Vault unlocked · locks in {}m", self.lock_in_min()))
            } else {
                div()
                    .id("vault-pill")
                    .h(px(26.))
                    .px(px(10.))
                    .rounded_full()
                    .bg(t.accent.opacity(0.1))
                    .border_1()
                    .border_color(t.accent.opacity(0.35))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(11.5))
                    .text_color(t.accent)
                    .child(icon("sparkles", 13., t.accent))
                    .child("Demo rack · nothing is saved")
            })
    }

    fn rail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let dark = t.mode == theme::Mode::Dark;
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
            .map(|d| {
                if t.rack {
                    d.bg(linear_gradient(
                        180.,
                        linear_color_stop(hsla(0., 0., 1., 0.02), 0.),
                        linear_color_stop(hsla(0., 0., 1., 0.), 1.),
                    ))
                } else {
                    d.bg(t.panel)
                }
            })
            .children(RAIL.iter().enumerate().map(|(i, name)| {
                let target = match i {
                    0 => Some(Screen::Rack),
                    1 => Some(Screen::Terminal),
                    2 => Some(Screen::Files),
                    3 => Some(Screen::Security),
                    4 => Some(Screen::Backups),
                    5 => Some(Screen::Keys),
                    6 => Some(Screen::Agent),
                    _ => None,
                };
                let on = target == Some(self.screen)
                    || (i == 0 && matches!(self.screen, Screen::Dashboard | Screen::Pins));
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
                    .when(on && !dark, |d| {
                        // Daylight: a solid tinted tile, no glow to smear on a light rail.
                        d.bg(t.accent_soft)
                            .border_color(if t.rack {
                                t.accent.opacity(0.45)
                            } else {
                                hsla(0., 0., 0., 0.)
                            })
                            .shadow(vec![BoxShadow {
                                color: rack::c(0xFF8A3D).opacity(if t.rack { 0.18 } else { 0. }),
                                offset: point(px(0.), px(1.)),
                                blur_radius: px(4.),
                                spread_radius: px(0.),
                                inset: false,
                            }])
                            .child(
                                div()
                                    .absolute()
                                    .left(px(-12.))
                                    .top(px(10.))
                                    .bottom(px(10.))
                                    .w(px(3.))
                                    .rounded_r(px(3.))
                                    .bg(t.accent),
                            )
                    })
                    .when(on && dark && !t.rack, |d| {
                        d.bg(t.accent_soft).child(
                            div()
                                .absolute()
                                .left(px(-12.))
                                .top(px(10.))
                                .bottom(px(10.))
                                .w(px(3.))
                                .rounded_r(px(3.))
                                .bg(t.accent),
                        )
                    })
                    .when(on && dark && t.rack, |d| {
                        // Night shift: a solid tinted tile and the amber edge marker.
                        d.bg(rack::c(0xF5A524).opacity(0.14))
                            .border_color(rack::c(0xF5A524).opacity(0.45))
                            .child(
                                div()
                                    .absolute()
                                    .left(px(-12.))
                                    .top(px(10.))
                                    .bottom(px(10.))
                                    .w(px(3.))
                                    .rounded_r(px(3.))
                                    .bg(rack::c(0xF5A524)),
                            )
                    })
                    .hover(move |d| {
                        d.bg(if dark {
                            hsla(0., 0., 1., 0.04)
                        } else {
                            hsla(0., 0., 0., 0.04)
                        })
                    })
                    .child(icon(
                        name,
                        18.,
                        match (on, dark) {
                            (true, true) if t.rack => rack::c(0xFFD27A),
                            (true, true) => t.accent,
                            (true, false) => t.accent,
                            _ => t.muted,
                        },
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
                                .border_color(if t.rack { t.void } else { t.panel })
                                .shadow(vec![BoxShadow {
                                    color: rack::c(0xFF6369).opacity(t.glow),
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
                                    self.lock_in_min() as f32
                                        / self.data.settings.lock_after_min.max(1) as f32,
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
                                    .child(format!("{}m", self.lock_in_min())),
                            ),
                    )
                    .child(
                        div()
                            .id("avatar")
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _: &ClickEvent, w, cx| {
                                this.go(Screen::Settings, w, cx)
                            }))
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

    fn header(&self, cx: &mut Context<Self>) -> impl IntoElement {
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
                            .child(crate::theme::caps(&t, &self.scan_line())),
                    )
                    .child(
                        div()
                            .text_size(px(if t.rack { 42. } else { 28. }))
                            .line_height(px(if t.rack { 42. } else { 34. }))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(if t.rack { "Your rack" } else { "Overview" }),
                    ),
            )
            .child({
                let rack_on = self.showing_rack();
                let opt = |id: &'static str, ic: &'static str, label: &'static str, on: bool| {
                    div()
                        .id(id)
                        .h(px(26.))
                        .px(px(12.))
                        .rounded(px(7.))
                        .border_1()
                        .border_color(hsla(0., 0., 0., 0.))
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .text_size(px(12.))
                        .cursor_pointer()
                        .map(|d| {
                            if on {
                                d.bg(t.accent_soft)
                                    .border_color(t.accent.opacity(0.35))
                                    .text_color(t.ink)
                            } else {
                                d.text_color(t.muted).hover(|d| d.text_color(t.ink))
                            }
                        })
                        .child(icon(ic, 13., if on { t.accent } else { t.muted }))
                        .child(label)
                };
                div()
                    .flex()
                    .p(px(3.))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t.glass_line)
                    .child(
                        opt("view-table", "rows-3", "Table", !rack_on).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                this.rack_view = Some(false);
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        opt("view-rack", "server", "Rack", rack_on).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                this.rack_view = Some(true);
                                cx.notify();
                            },
                        )),
                    )
            })
            .child(
                div()
                    .h(px(34.))
                    .px(px(12.))
                    .rounded(px(9.))
                    .border_1()
                    .border_color(t.glass_line)
                    .bg(if t.rack {
                        hsla(0., 0., 0., 0.25)
                    } else {
                        t.panel
                    })
                    .flex()
                    .items_center()
                    .gap(px(7.))
                    .text_size(px(12.))
                    .text_color(t.muted)
                    .child(icon("arrow-down-wide-narrow", 13., t.muted))
                    .child("Riskiest on top")
                    .child(icon("chevron-down", 12., t.faint)),
            )
            .child({
                let label = match fixable {
                    1 => "Fix 1 thing safely".to_string(),
                    n => format!("Fix {n} things safely"),
                };
                let b = server::glow_button("fix-safely", label, "⌘F").on_click(cx.listener(
                    move |this, _: &ClickEvent, _, cx| {
                        if fixable > 0 {
                            this.screen = Screen::Security;
                            cx.notify();
                        }
                    },
                ));
                if fixable == 0 {
                    server::disabled(b)
                } else {
                    b
                }
            })
    }

    /// Whether the servers screen shows the rack cabinet or the table.
    pub fn showing_rack(&self) -> bool {
        self.rack_view.unwrap_or(self.theme.rack)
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
            slots.push(
                rack::open_slot(used, RACK_U - used)
                    .id("open-slot")
                    .cursor_pointer()
                    .on_click(
                        cx.listener(|this, _: &ClickEvent, window, cx| this.start_add(window, cx)),
                    )
                    .into_any_element(),
            );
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
            meta.push_str(" · read-only checks");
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

    fn inspector(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let Some(u) = self.fleet.get(self.selected) else {
            return server::glass(&t)
                .w(px(334.))
                .p(px(20.))
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(
                    div()
                        .text_size(px(10.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.muted)
                        .child("EMPTY RACK"),
                )
                .child(
                    div()
                        .text_size(px(20.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.ink)
                        .child("Rack your first server"),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(t.muted)
                        .child("Rackline signs in with your SSH key, checks the host key and reads the server. Nothing is installed on it."),
                )
                .child(
                    div().mt(px(6.)).flex().child(
                        server::glow_button("first-server", "Rack a server", "⌘N").on_click(
                            cx.listener(|this, _: &ClickEvent, w, cx| this.start_add(w, cx)),
                        ),
                    ),
                )
                .into_any_element();
        };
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
                if l.hours_ago == u32::MAX {
                    format!("{} · {}", l.user, l.from)
                } else {
                    format!("{} · {}h ago · {}", l.user, l.hours_ago, l.from)
                },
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
        let light = t.mode == Mode::Light;
        let card = |border: Hsla| {
            if !t.rack {
                return server::glass(&t).border_color(border);
            }
            div()
                .rounded(px(14.))
                .when(!light, |d| {
                    d.bg(linear_gradient(
                        180.,
                        linear_color_stop(hsla(0., 0., 1., 0.045), 0.),
                        linear_color_stop(hsla(0., 0., 1., 0.012), 1.),
                    ))
                })
                // Daylight: a solid card, or the shadow shows through the glass.
                .when(light, |d| d.bg(t.panel))
                .border_1()
                .border_color(border)
                .shadow(vec![BoxShadow {
                    color: hsla(0., 0., 0., if light { 0.12 } else { 0.9 }),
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
                card(if t.rack {
                    col.opacity(0.35)
                } else {
                    t.glass_line
                })
                .when(!t.rack, |d| {
                    d.overflow_hidden().child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .right_0()
                            .h(px(3.))
                            .bg(col),
                    )
                })
                .when(t.rack, |d| {
                    d.bg(linear_gradient(
                        180.,
                        linear_color_stop(col.opacity(0.07), 0.),
                        linear_color_stop(hsla(0., 0., 1., 0.012), 0.4),
                    ))
                })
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
                                .child(if t.rack {
                                    format!("PULLED OUT · U{u_no}")
                                } else {
                                    "SELECTED SERVER".to_string()
                                }),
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
                        .child({
                            let score = match u.scan {
                                fleet::Scan::Pending | fleet::Scan::Failed(_) => None,
                                _ => Some(u.assessment.score),
                            };
                            let label = score.map_or("--".to_string(), |s| s.to_string());
                            if t.rack {
                                div()
                                    .font_family(MONO)
                                    .text_size(px(24.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(col)
                                    .child(label)
                            } else {
                                div()
                                    .relative()
                                    .flex_none()
                                    .self_center()
                                    .size(px(46.))
                                    .child(
                                        server::ring(
                                            score.unwrap_or(0) as f32 / 100.,
                                            col,
                                            col,
                                            t.glass_line,
                                            4.,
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
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(col)
                                            .child(label),
                                    )
                            }
                        }),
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
            .when(t.rack, |d| {
                d.child(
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
            })
            .into_any_element()
    }
}

impl Render for Rackline {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sys = match window.appearance() {
            WindowAppearance::Light | WindowAppearance::VibrantLight => Mode::Light,
            _ => Mode::Dark,
        };
        if sys != self.system_mode {
            self.system_mode = sys;
            self.apply_settings();
        }
        rack::set_daylight(self.theme.mode == Mode::Light);
        theme::set_current(&self.theme);
        let body = match self.phase {
            gate::Phase::Locked => self.lock_screen(window, cx),
            gate::Phase::Welcome => self.welcome_screen(window, cx),
            gate::Phase::Open => self.app_screen(window, cx),
        };
        // Focus can be left on a view that is gone; take it back so keys land.
        if !self.root_focus.contains_focused(window, cx) {
            self.root_focus.focus(window, cx);
        }
        div()
            .size_full()
            .track_focus(&self.root_focus)
            .font_family(SANS)
            .on_mouse_move(cx.listener(|this, _: &MouseMoveEvent, _, _| this.touch()))
            .capture_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                this.touch();
                if this.on_shortcut(ev, window, cx) {
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                // Escape closes the command preview wherever focus is.
                if ev.keystroke.key == "escape" && this.screen == Screen::Agent && this.agent_busy()
                {
                    this.agent_stop(cx);
                    cx.stop_propagation();
                    return;
                }
                if ev.keystroke.key == "escape" && this.preview.is_some() {
                    this.preview = None;
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .child(body)
    }
}

impl Rackline {
    fn app_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let adding = self.screen == Screen::Pins && self.add.is_some();
        if self.fleet.is_empty()
            && !adding
            && matches!(
                self.screen,
                Screen::Dashboard | Screen::Terminal | Screen::Files | Screen::Pins
            )
        {
            self.screen = Screen::Rack;
        }
        self.selected = self.selected.min(self.fleet.len().saturating_sub(1));
        let t = self.theme;
        let page: AnyElement = match self.screen {
            Screen::Rack => div()
                .flex()
                .flex_col()
                .gap(px(14.))
                .child(self.header(cx))
                .when(!self.showing_rack() && !self.fleet.is_empty(), |d| {
                    d.child(self.fleet_summary())
                })
                .child(
                    div()
                        .flex()
                        .gap(px(20.))
                        .items_start()
                        .child(if self.showing_rack() {
                            self.cabinet(cx).into_any_element()
                        } else {
                            self.fleet_table(cx)
                        })
                        .when(self.showing_rack() || t.rack, |d| {
                            d.child(
                                // The pulled-out server's card slides in beside the rack.
                                div()
                                    .map(|d| {
                                        if self.showing_rack() {
                                            d.flex_1()
                                        } else {
                                            d.w(px(340.)).flex_none()
                                        }
                                    })
                                    .min_w_0()
                                    .flex()
                                    .child(self.inspector(cx))
                                    .with_animation(
                                        SharedString::from(format!("insp-{}", self.selected)),
                                        Animation::new(std::time::Duration::from_millis(260))
                                            .with_easing(ease_out_quint()),
                                        |d, k| d.opacity(k).ml(px((1. - k) * 18.)),
                                    ),
                            )
                        }),
                )
                .into_any_element(),
            Screen::Dashboard => self.dashboard(window, cx).into_any_element(),
            Screen::Terminal => self.terminal(window, cx).into_any_element(),
            Screen::Files => self.files_screen(window, cx).into_any_element(),
            Screen::Pins => self.pins_screen(window, cx),
            Screen::Security => self.security_screen(window, cx),
            Screen::Keys => self.keys_screen(cx),
            Screen::Backups => self.backups_screen(cx),
            Screen::Settings => self.settings_screen(window, cx),
            Screen::Agent => self.agent_screen(window, cx),
        };
        let clean = !t.rack;
        // Clean: one sidebar everywhere (places, servers, vault), with the
        // Keys and Agent panels beside it where those screens need them.
        // Wide, dense screens keep the slim icon rail instead.
        let wide = matches!(self.screen, Screen::Backups | Screen::Keys | Screen::Agent);
        let workspace: Option<AnyElement> =
            (clean && !wide).then(|| self.rack_sidebar(window, cx).into_any_element());
        let sidebar: Option<AnyElement> = match self.screen {
            _ if clean && !matches!(self.screen, Screen::Keys | Screen::Agent) => None,
            Screen::Dashboard | Screen::Terminal | Screen::Files => {
                Some(self.rack_sidebar(window, cx).into_any_element())
            }
            Screen::Security => Some(self.security_sidebar(cx)),
            Screen::Keys => Some(self.keys_sidebar(cx)),
            Screen::Settings => Some(self.settings_sidebar(cx)),
            // Until an agent is set up there is nothing to chat with.
            Screen::Agent if self.agent_in_setup() => None,
            Screen::Agent => Some(self.agent_sidebar(window, cx)),
            _ => None,
        };
        let with_sidebar = self.screen != Screen::Rack || clean;
        let server_tabs = clean
            && !self.fleet.is_empty()
            && matches!(
                self.screen,
                Screen::Dashboard | Screen::Terminal | Screen::Files
            );
        let ws_header = server_tabs.then(|| self.workspace_header(cx).into_any_element());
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
            .when(t.mode == Mode::Dark && !t.rack, |d| {
                d.child(
                    server::bloom(t.accent.opacity(0.07), 900.)
                        .left(px(420.))
                        .top(px(-420.)),
                )
            })
            .when(t.mode == Mode::Dark && t.rack, |d| {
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
                    .when(!clean || wide, |d| d.child(self.rail(cx)))
                    .children(workspace)
                    .children(sidebar)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(pad_x))
                            .pt(px(pad_t))
                            .pb(px(pad_b))
                            .flex()
                            .flex_col()
                            .children(ws_header)
                            .child(
                                // A short fade and rise each time the screen
                                // (or the server on it) changes.
                                div()
                                    .flex_1()
                                    .min_h_0()
                                    .flex()
                                    .flex_col()
                                    .child(page)
                                    .with_animation(
                                        SharedString::from(format!(
                                            "page-{:?}-{}",
                                            self.screen,
                                            if self.screen == Screen::Rack {
                                                0
                                            } else {
                                                self.selected
                                            }
                                        )),
                                        Animation::new(std::time::Duration::from_millis(220))
                                            .with_easing(ease_out_quint()),
                                        |d, k| d.opacity(0.35 + 0.65 * k).mt(px((1. - k) * 8.)),
                                    ),
                            ),
                    ),
            )
            .children(self.status_bar(cx))
            .into_any_element()
    }

    /// A one-line note at the bottom: the running fix, or the last message.
    fn status_bar(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let t = self.theme;
        let (text, col, busy) = match (&self.job, &self.toast) {
            (Some(j), _) if self.screen != Screen::Pins => match &j.state {
                pins::JobState::Running(what) => (format!("{} · {what}…", j.title), t.accent, true),
                pins::JobState::Done { ok, msg } => (
                    format!("{} · {msg}", j.title),
                    if *ok { t.ok } else { t.danger },
                    false,
                ),
            },
            (_, Some(m)) => (m.clone(), t.muted, false),
            _ => return None,
        };
        Some(
            div()
                .absolute()
                .bottom(px(14.))
                .left(px(80.))
                .right(px(16.))
                .flex()
                .justify_center()
                .child(
                    server::glass(&t)
                        .bg(if t.mode == Mode::Dark {
                            rack::c(0x101315)
                        } else {
                            rack::c(0xFFFFFF)
                        })
                        .h(px(36.))
                        .px(px(14.))
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .child(icon(if busy { "loader" } else { "info" }, 13., col))
                        .child(div().text_size(px(12.)).text_color(t.ink).child(text))
                        .child(
                            div()
                                .id("status-close")
                                .ml(px(6.))
                                .cursor_pointer()
                                .child(icon("x", 12., t.muted))
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    if this.job.as_ref().is_some_and(|j| {
                                        matches!(j.state, pins::JobState::Done { .. })
                                    }) {
                                        this.job = None;
                                    }
                                    this.toast = None;
                                    cx.notify();
                                })),
                        ),
                )
                .into_any_element(),
        )
    }

    /// "CHECKED OVER SSH 40 S AGO · …" from the real scan time.
    pub fn scan_line(&self) -> String {
        let tail = "NOTHING INSTALLED ON YOUR SERVERS";
        if self.fleet.iter().all(|u| u.is_demo()) && !self.fleet.is_empty() {
            return format!("DEMO DATA · {tail}");
        }
        match self.last_scan {
            Some(at) => {
                let s = at.elapsed().as_secs();
                let ago = if s < 60 {
                    format!("{s} S")
                } else {
                    format!("{} MIN", s / 60)
                };
                format!("CHECKED OVER SSH {ago} AGO · {tail}")
            }
            None if self.fleet.is_empty() => format!("EMPTY RACK · {tail}"),
            None => format!("CHECKING OVER SSH · {tail}"),
        }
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
                    traffic_light_position: Some(point(px(16.), px(16.))),
                }),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, |_, cx| cx.new(Rackline::new)).expect("open window");
        });
}
