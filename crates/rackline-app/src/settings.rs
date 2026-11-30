//! Settings (design 11). Everything here is saved inside the vault.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_vault::{KdfParams, Session};
use zeroize::Zeroizing;

use crate::field::FieldId;
use crate::live;
use crate::pins::toggle;
use crate::rack::c;
use crate::server::{glass, glow_button, side_panel};
use crate::store::{self, Glow, Look, ThemePref, ACCENTS};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline, Screen};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SettingsTab {
    General,
    #[default]
    Appearance,
    Terminal,
    Keys,
    Vault,
    Security,
    Shortcuts,
    Privacy,
}

const TABS: [(SettingsTab, &str, &str); 8] = [
    (SettingsTab::General, "General", "sliders-horizontal"),
    (SettingsTab::Appearance, "Personalisation", "palette"),
    (SettingsTab::Terminal, "Terminal", "square-terminal"),
    (SettingsTab::Keys, "Keys & YubiKey", "key"),
    (SettingsTab::Vault, "Vault & lock", "lock"),
    (SettingsTab::Security, "Security", "shield"),
    (SettingsTab::Shortcuts, "Shortcuts", "keyboard"),
    (SettingsTab::Privacy, "Privacy", "eye-off"),
];

/// Daylight runs from 07:00 to 19:00 when scheduled.
fn daylight_now() -> bool {
    let h = jiff::ZonedDateTime::now().hour();
    (7..19).contains(&h)
}

/// An app shortcut: ⌘ on macOS, Ctrl+Shift elsewhere so the terminal keeps
/// its own Ctrl keys. Returns the key and whether Shift (macOS) or Alt
/// (elsewhere) was also held.
pub fn shortcut(ev: &KeyDownEvent) -> Option<(&str, bool)> {
    let m = ev.keystroke.modifiers;
    // Linux reports Shift+, as "<" with shift already applied.
    let k = match ev.keystroke.key.as_str() {
        "<" => ",",
        k => k,
    };
    if cfg!(target_os = "macos") {
        (m.platform && !m.control).then_some((k, m.shift))
    } else {
        (m.control && (m.shift || k == ",") && !m.platform).then_some((k, m.alt))
    }
}

/// How a shortcut is written on this platform.
pub fn keys_label(key: &str, extra: bool) -> String {
    if cfg!(target_os = "macos") {
        format!("⌘{}{}", if extra { "⇧" } else { "" }, key.to_uppercase())
    } else {
        format!(
            "Ctrl+Shift+{}{}",
            if extra { "Alt+" } else { "" },
            key.to_uppercase()
        )
    }
}

/// What each shortcut does, for the Shortcuts page.
pub const SHORTCUTS: [(&str, bool, &str); 5] = [
    ("n", false, "Rack a new server"),
    ("f", false, "Fix things safely (Security)"),
    ("l", false, "Lock the vault now"),
    ("l", true, "Switch Night shift and Daylight"),
    (",", false, "Open Settings"),
];

impl Rackline {
    /// Rebuild the theme from the saved settings.
    pub fn apply_settings(&mut self) {
        let s = &self.data.settings;
        let mode = if s.schedule_daylight {
            if daylight_now() {
                Mode::Light
            } else {
                Mode::Dark
            }
        } else {
            match s.theme {
                ThemePref::Light => Mode::Light,
                ThemePref::Dark => Mode::Dark,
                ThemePref::System => self.system_mode,
            }
        };
        let rack = s.look == Look::Rack;
        let mut t = match (rack, mode) {
            (true, Mode::Light) => Theme::light(),
            (true, Mode::Dark) => Theme::dark(),
            (false, Mode::Light) => Theme::clean_light(),
            (false, Mode::Dark) => Theme::clean_dark(),
        };
        let a = c(ACCENTS[s.accent.min(ACCENTS.len() - 1)]);
        if s.accent != 0 {
            t.accent = a;
            t.accent_soft = a.opacity(0.12);
            if rack {
                t.warn = c(ACCENTS[0]);
            }
        }
        // Glow belongs to the rack look; the Clean look is always flat.
        t.glow = match (rack, s.glow) {
            (false, _) | (_, Glow::Off) => 0.,
            (_, Glow::Full) => 1.,
            (_, Glow::Subtle) => 0.5,
        };
        self.theme = t;
    }

    pub fn set_theme(&mut self, pref: ThemePref, cx: &mut Context<Self>) {
        self.data.settings.theme = pref;
        self.data.settings.schedule_daylight = false;
        self.apply_settings();
        self.save_vault();
        cx.notify();
    }

    fn change_settings(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut store::Settings)) {
        f(&mut self.data.settings);
        self.apply_settings();
        self.save_vault();
        cx.notify();
    }

    /// Terminal text size in px, and its line height.
    pub fn term_px(&self) -> (f32, f32) {
        let f = self.data.settings.terminal_font_px.clamp(10, 20) as f32;
        (f, (f * 1.4).round())
    }

    /// Handle an app shortcut. Returns true when it was one.
    pub fn on_shortcut(
        &mut self,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.phase != crate::gate::Phase::Open {
            return false;
        }
        let Some((k, extra)) = shortcut(ev) else {
            return false;
        };
        match (k, extra) {
            ("n", false) => self.start_add(window, cx),
            ("f", false) => {
                self.screen = Screen::Security;
                cx.notify();
            }
            ("l", false) => self.lock(cx),
            ("l", true) => {
                let next = if self.theme.mode == Mode::Dark {
                    ThemePref::Light
                } else {
                    ThemePref::Dark
                };
                self.set_theme(next, cx);
            }
            (",", false) => {
                self.screen = Screen::Settings;
                cx.notify();
            }
            _ => return false,
        }
        true
    }

    /// Re-seal the vault under a new master password.
    fn change_password(&mut self, cx: &mut Context<Self>) {
        if self.pw_busy {
            return;
        }
        let old = Zeroizing::new(self.fields[&FieldId::OldPassword].as_str().to_string());
        let new = Zeroizing::new(self.fields[&FieldId::NewPassword].as_str().to_string());
        let again = Zeroizing::new(self.fields[&FieldId::ConfirmPassword].as_str().to_string());
        let fail = |this: &mut Self, msg: &str, cx: &mut Context<Self>| {
            this.pw_msg = Some((false, msg.to_string()));
            cx.notify();
        };
        if new.chars().count() < 12 {
            return fail(
                self,
                "Use at least 12 characters. A short sentence works well.",
                cx,
            );
        }
        if new.as_str() != again.as_str() {
            return fail(self, "The two new passwords are different.", cx);
        }
        let Some(path) = store::vault_path() else {
            return fail(self, "Could not find the vault file.", cx);
        };
        let data = self.data.clone();
        self.pw_busy = true;
        self.pw_msg = None;
        cx.notify();
        let ep = self.epoch;
        cx.spawn(async move |this, cx| {
            let res = live::rt()
                .spawn_blocking(move || {
                    // The current password must open the vault on disk.
                    Session::open_file::<store::VaultData>(&path, old.as_bytes())
                        .map_err(|_| "That is not the current master password.".to_string())?;
                    let s = Session::create(new.as_bytes(), KdfParams::default())
                        .map_err(|e| e.to_string())?;
                    s.save_file(&path, &data).map_err(|e| e.to_string())?;
                    Ok::<_, String>(s)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.pw_busy = false;
                if this.epoch != ep {
                    return;
                }
                for id in [
                    FieldId::OldPassword,
                    FieldId::NewPassword,
                    FieldId::ConfirmPassword,
                ] {
                    if let Some(f) = this.fields.get_mut(&id) {
                        f.clear();
                    }
                }
                match res {
                    Ok(Ok(s)) => {
                        this.session = Some(std::sync::Arc::new(s));
                        this.pw_msg = Some((
                            true,
                            "Master password changed. The vault is sealed with the new one.".into(),
                        ));
                    }
                    Ok(Err(e)) => this.pw_msg = Some((false, e)),
                    Err(e) => this.pw_msg = Some((false, e.to_string())),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn on_password_submit(&mut self, cx: &mut Context<Self>) {
        self.change_password(cx);
    }

    // ------------------------------------------------------------- views

    pub fn settings_sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let items: Vec<_> = TABS
            .iter()
            .map(|(tab, label, ic)| {
                let on = self.settings_tab == *tab;
                let tab = *tab;
                div()
                    .id(SharedString::from(format!("set-{label}")))
                    .flex()
                    .items_center()
                    .gap(px(11.))
                    .h(px(34.))
                    .px(px(12.))
                    .rounded(px(9.))
                    .cursor_pointer()
                    .when(on, |d| {
                        d.bg(t.accent_soft)
                            .border_1()
                            .border_color(t.accent.opacity(0.3))
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.settings_tab = tab;
                        this.pw_msg = None;
                        cx.notify();
                    }))
                    .child(icon(ic, 15., if on { t.accent } else { t.muted }))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .text_color(if on { t.ink } else { t.muted })
                            .child(*label),
                    )
            })
            .collect();
        side_panel(&t)
            .child(
                div()
                    .px(px(4.))
                    .pb(px(14.))
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.ink)
                    .child("Settings"),
            )
            .child(div().flex().flex_col().gap(px(2.)).children(items))
            .child(div().flex_1())
            .child(
                glass(&t)
                    .p(px(14.))
                    .text_size(px(12.))
                    .line_height(px(17.))
                    .text_color(t.muted)
                    .child("Settings live in your encrypted vault. Nothing syncs to a cloud."),
            )
            .into_any_element()
    }

    pub fn settings_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let (title, sub): (&str, String) = match self.settings_tab {
            SettingsTab::General => ("General", "Where things live and what Rackline is doing.".into()),
            SettingsTab::Appearance => (
                "Personalisation",
                format!(
                    "Pick a look, then light or dark. Switch light and dark any time from the title bar, or press {}.",
                    keys_label("l", true)
                ),
            ),
            SettingsTab::Terminal => ("Terminal", "How the SSH terminal looks and behaves.".into()),
            SettingsTab::Keys => (
                "Keys & YubiKey",
                "The keys Rackline signs in with. Private keys never leave this computer.".into(),
            ),
            SettingsTab::Vault => (
                "Vault & lock",
                "One encrypted file holds your rack and settings. It locks when you step away.".into(),
            ),
            SettingsTab::Security => (
                "Security",
                "Host keys you trusted and every change Rackline made to a server.".into(),
            ),
            SettingsTab::Shortcuts => ("Shortcuts", "Keys that work from anywhere in the app.".into()),
            SettingsTab::Privacy => ("Privacy", "What leaves this computer, and what never does.".into()),
        };
        let body: AnyElement = match self.settings_tab {
            SettingsTab::Appearance => self.appearance_page(cx),
            SettingsTab::General => self.general_page(),
            SettingsTab::Terminal => self.terminal_page(cx),
            SettingsTab::Keys => self.keys_page(),
            SettingsTab::Vault => self.vault_page(window, cx),
            SettingsTab::Security => self.security_page(cx),
            SettingsTab::Shortcuts => self.shortcuts_page(),
            SettingsTab::Privacy => self.privacy_page(),
        };
        div()
            .id("settings-page")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(6.))
            .px(px(18.))
            .child(
                div()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.muted)
                    .child("SETTINGS"),
            )
            .child(
                div()
                    .text_size(px(36.))
                    .line_height(px(42.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.ink)
                    .child(title),
            )
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(t.muted)
                    .mb(px(14.))
                    .child(sub),
            )
            .when(!t.rack, |d| d.child(self.settings_tabs(cx)))
            .child(body)
            .into_any_element()
    }

    /// Clean look: the settings sections as tabs across the page.
    fn settings_tabs(&self, cx: &mut Context<Self>) -> Div {
        let t = self.theme;
        div()
            .flex()
            .flex_wrap()
            .gap(px(22.))
            .mb(px(18.))
            .border_b_1()
            .border_color(t.glass_line)
            .children(TABS.iter().map(|(tab, label, _)| {
                let on = self.settings_tab == *tab;
                let tab = *tab;
                div()
                    .id(SharedString::from(format!("stab-{label}")))
                    .h(px(36.))
                    .flex()
                    .items_center()
                    .border_b_2()
                    .border_color(if on {
                        t.accent
                    } else {
                        gpui_kit::transparent_black()
                    })
                    .text_size(px(13.))
                    .font_weight(if on {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if on { t.ink } else { t.muted })
                    .cursor_pointer()
                    .child(*label)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.settings_tab = tab;
                        this.pw_msg = None;
                        cx.notify();
                    }))
            }))
    }

    // ------------------------------------------------------------- pages

    fn appearance_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let s = &self.data.settings;
        let pref = if s.schedule_daylight {
            None
        } else {
            Some(s.theme)
        };
        let card = |id: &'static str,
                    kind: ThemePref,
                    label: &'static str,
                    tag: &'static str,
                    cx: &mut Context<Self>| {
            let on = pref == Some(kind);
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .p(px(10.))
                .rounded(px(14.))
                .border_1()
                .border_color(if on {
                    t.accent.opacity(0.8)
                } else {
                    t.glass_line
                })
                .when(on, |d| {
                    d.shadow(vec![BoxShadow {
                        color: t.accent.opacity(0.25 * t.glow),
                        offset: point(px(0.), px(0.)),
                        blur_radius: px(24.),
                        spread_radius: px(-4.),
                        inset: false,
                    }])
                })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_theme(kind, cx)))
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(theme_preview(kind, t.rack).h(px(130.)).w_full())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(9.))
                        .px(px(2.))
                        .child(radio(&t, on))
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .child(label),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.5))
                                .text_color(t.faint)
                                .child(tag),
                        ),
                )
        };
        let cards = div()
            .flex()
            .gap(px(14.))
            .child(card("th-dark", ThemePref::Dark, "Night shift", "dark", cx))
            .child(card("th-light", ThemePref::Light, "Daylight", "light", cx))
            .child(card(
                "th-auto",
                ThemePref::System,
                "Match system",
                "auto",
                cx,
            ));

        let look = s.look;
        let look_card = |id: &'static str,
                         kind: Look,
                         label: &'static str,
                         sub: &'static str,
                         cx: &mut Context<Self>| {
            let on = look == kind;
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .p(px(10.))
                .rounded(px(12.))
                .border_1()
                .border_color(if on {
                    t.accent.opacity(0.8)
                } else {
                    t.glass_line
                })
                .bg(t.panel)
                .cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.rack_view = None;
                    this.change_settings(cx, |s| s.look = kind)
                }))
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(
                    look_preview(kind == Look::Rack, t.mode == Mode::Dark)
                        .h(px(110.))
                        .w_full(),
                )
                .child(
                    div()
                        .flex()
                        .items_start()
                        .gap(px(9.))
                        .px(px(2.))
                        .child(div().pt(px(2.)).child(radio(&t, on)))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.ink)
                                        .child(label),
                                )
                                .child(div().text_size(px(12.)).text_color(t.muted).child(sub)),
                        ),
                )
        };
        let looks = div()
            .flex()
            .gap(px(14.))
            .child(look_card(
                "look-clean",
                Look::Clean,
                "Clean",
                "Flat panels, a server table and a calm blue accent. The default.",
                cx,
            ))
            .child(look_card(
                "look-rack",
                Look::Rack,
                "Server rack",
                "Your servers as hardware: faceplates, LEDs and amber glow.",
                cx,
            ));

        let swatches = div()
            .flex()
            .gap(px(10.))
            .children(ACCENTS.iter().enumerate().map(|(i, hex)| {
                let on = s.accent == i;
                // The first swatch is each look's own accent.
                let hex = if i == 0 && s.look == Look::Clean {
                    &CLEAN_ACCENT
                } else {
                    hex
                };
                div()
                    .id(SharedString::from(format!("accent-{i}")))
                    .size(px(28.))
                    .rounded_full()
                    .p(px(on as u8 as f32 * 2.))
                    .border_2()
                    .border_color(if on {
                        c(*hex)
                    } else {
                        gpui_kit::transparent_black()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.change_settings(cx, |s| s.accent = i)
                    }))
                    .child(div().size_full().rounded_full().bg(c(*hex)))
            }));

        let sched = s.schedule_daylight;
        let follows = s.terminal_follows_theme;
        let glow = s.glow;
        let (fpx, _) = self.term_px();
        div()
            .flex()
            .flex_col()
            .child(section(&t, "LOOK"))
            .child(looks)
            .child(div().h(px(10.)))
            .child(section(&t, "MODE"))
            .child(cards)
            .child(div().h(px(14.)))
            .child(row(
                &t,
                "Accent",
                "Used for focus, live traffic and the primary button.",
                swatches,
            ))
            .child(row(
                &t,
                "Schedule Daylight",
                "Light from 07:00 to 19:00, Night shift after dark.",
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(11.))
                            .text_color(t.faint)
                            .child("07:00 – 19:00"),
                    )
                    .child(
                        div()
                            .id("sched")
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.change_settings(cx, |s| s.schedule_daylight = !sched)
                            }))
                            .child(toggle(&t, sched, false)),
                    ),
            ))
            .child(row(
                &t,
                "Terminal follows the app theme",
                "Or keep the terminal dark even in Daylight.",
                div()
                    .id("follows")
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.change_settings(cx, |s| s.terminal_follows_theme = !follows)
                    }))
                    .child(toggle(&t, follows, false)),
            ))
            .when(s.look == Look::Rack, |d| {
                d.child(row(
                    &t,
                    "Glow and motion",
                    "Turn off for a flat look, low-power mode or screen sharing.",
                    segmented(
                        &t,
                        "glow",
                        &[
                            ("Full", glow == Glow::Full),
                            ("Subtle", glow == Glow::Subtle),
                            ("Off", glow == Glow::Off),
                        ],
                        cx,
                        |this, i, cx| {
                            let g = [Glow::Full, Glow::Subtle, Glow::Off][i];
                            this.change_settings(cx, |s| s.glow = g)
                        },
                    ),
                ))
            })
            .child(row(
                &t,
                "Terminal font",
                "Ligatures off, so every character is exactly what runs.",
                font_control(&t, fpx, cx),
            ))
            .into_any_element()
    }

    fn general_page(&self) -> AnyElement {
        let t = self.theme;
        let n = self.fleet.iter().filter(|u| !u.is_demo()).count();
        div()
            .flex()
            .flex_col()
            .child(row(
                &t,
                "Vault file",
                "Your rack, settings and change log, sealed with your master password.",
                mono(&t, store::vault_path_short()),
            ))
            .child(row(
                &t,
                "The rack",
                "Servers are read over SSH when you unlock. Checks change nothing.",
                mono(&t, format!("{n} server{}", if n == 1 { "" } else { "s" })),
            ))
            .child(row(
                &t,
                "Agentless",
                "Nothing is installed on your servers. Every change shows its commands first.",
                mono(&t, "read-only checks".into()),
            ))
            .child(row(
                &t,
                "Version",
                "Rackline is built from source you can read.",
                mono(&t, format!("v{}", env!("CARGO_PKG_VERSION"))),
            ))
            .into_any_element()
    }

    fn terminal_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let follows = self.data.settings.terminal_follows_theme;
        let (fpx, _) = self.term_px();
        div()
            .flex()
            .flex_col()
            .child(row(
                &t,
                "Font size",
                "Geist Mono. The terminal re-fits its columns when it changes.",
                font_control(&t, fpx, cx),
            ))
            .child(row(
                &t,
                "Follow the app theme",
                "Off keeps the terminal dark even in Daylight.",
                div()
                    .id("follows2")
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.change_settings(cx, |s| s.terminal_follows_theme = !follows)
                    }))
                    .child(toggle(&t, follows, false)),
            ))
            .child(row(
                &t,
                "Production servers",
                "Servers marked production get a red-tinted terminal so you know where you are.",
                mono(&t, "always on".into()),
            ))
            .child(row(
                &t,
                "Clipboard from servers",
                "Remote programs can neither read nor replace your clipboard (OSC 52 is off).",
                mono(&t, "blocked".into()),
            ))
            .into_any_element()
    }

    fn keys_page(&self) -> AnyElement {
        let t = self.theme;
        let keys = store::local_keys();
        let agent = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|s| !s.is_empty());
        let mut page = div().flex().flex_col().child(row(
            &t,
            "ssh-agent",
            "Hardware keys such as a YubiKey sign through the agent; Rackline never sees the private half.",
            mono(&t, if agent { "connected".into() } else { "not running".into() }),
        ));
        if keys.is_empty() {
            page = page.child(row(
                &t,
                "Keys in ~/.ssh",
                "No public keys found. Rackline uses your agent, or the IdentityFile in ~/.ssh/config.",
                mono(&t, "none".into()),
            ));
        }
        for k in keys {
            let name = if k.comment.is_empty() {
                k.file.clone()
            } else {
                k.comment.clone()
            };
            let fp = rackline_ssh::keys::fingerprint(
                if k.hardware {
                    "sk-ssh-ed25519@openssh.com"
                } else {
                    "ssh-ed25519"
                },
                &k.blob,
            )
            .map(|f| f.0)
            .unwrap_or_default();
            page = page.child(row(
                &t,
                &name,
                &format!(
                    "~/.ssh/{}.pub{}",
                    k.file,
                    if fp.is_empty() {
                        String::new()
                    } else {
                        format!(" · {fp}")
                    }
                ),
                mono(
                    &t,
                    if k.hardware {
                        "hardware key".into()
                    } else {
                        "file key".into()
                    },
                ),
            ));
        }
        page.into_any_element()
    }

    fn vault_page(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let after = self.data.settings.lock_after_min;
        let opts = [5u32, 15, 30, 60];
        let field = |id: FieldId, label: &'static str, cx: &mut Context<Self>| {
            div()
                .flex()
                .flex_col()
                .gap(px(5.))
                .child(div().text_size(px(11.5)).text_color(t.muted).child(label))
                .child(
                    self.input(id, true, 13., window, cx)
                        .h(px(36.))
                        .px(px(12.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(if self.focused(id, window) {
                            t.accent.opacity(0.7)
                        } else {
                            t.glass_line
                        })
                        .bg(if t.mode == Mode::Dark {
                            hsla(0., 0., 0., 0.3)
                        } else {
                            hsla(0., 0., 1., 0.8)
                        })
                        .flex()
                        .items_center(),
                )
        };
        let f_old = field(FieldId::OldPassword, "Current master password", cx);
        let f_new = field(FieldId::NewPassword, "New master password", cx);
        let f_again = field(FieldId::ConfirmPassword, "New password again", cx);
        let msg = self.pw_msg.clone();
        let busy = self.pw_busy;
        div()
            .flex()
            .flex_col()
            .child(row(
                &t,
                "Lock after",
                "Idle minutes before the vault locks and every connection closes.",
                segmented(
                    &t,
                    "lockafter",
                    &[
                        ("5 min", after == 5),
                        ("15 min", after == 15),
                        ("30 min", after == 30),
                        ("1 hour", after == 60),
                    ],
                    cx,
                    move |this, i, cx| this.change_settings(cx, |s| s.lock_after_min = opts[i]),
                ),
            ))
            .child(row(
                &t,
                "Lock now",
                &format!("Wipes the key from memory and closes every session. {}", keys_label("l", false)),
                div()
                    .id("lock-now")
                    .h(px(32.))
                    .px(px(14.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .text_color(t.ink)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.lock(cx)))
                    .child(icon("lock", 13., t.muted))
                    .child("Lock"),
            ))
            .child(row(
                &t,
                "Encryption",
                "Argon2id turns your password into a key; XChaCha20-Poly1305 seals the file.",
                mono(&t, "argon2id · xchacha20".into()),
            ))
            .child(
                div()
                    .py(px(16.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(div().text_size(px(14.)).text_color(t.ink).child("Change master password"))
                            .child(div().text_size(px(12.5)).text_color(t.muted).child(
                                "The vault is re-sealed with a fresh salt. There is no recovery: write the new one down somewhere safe.",
                            )),
                    )
                    .child(div().flex().gap(px(12.)).child(f_old.flex_1()).child(f_new.flex_1()).child(f_again.flex_1()))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(14.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(12.))
                                    .children(msg.map(|(ok, m)| {
                                        div().text_color(if ok { t.ok } else { t.danger }).child(m)
                                    })),
                            )
                            .child(
                                glow_button("pw-change", if busy { "Re-sealing…" } else { "Change password" }, "↵")
                                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.change_password(cx))),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn security_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let mut page = div().flex().flex_col();
        page = page.child(section(&t, "HOST KEYS YOU TRUSTED IN RACKLINE"));
        if self.data.pins.is_empty() {
            page = page.child(note(
                &t,
                "None yet. Keys from ~/.ssh/known_hosts are trusted as they are.",
            ));
        }
        for (i, p) in self.data.pins.iter().enumerate() {
            page = page.child(row(
                &t,
                &p.host,
                &format!("{} · added {}", p.fingerprint, p.added),
                div()
                    .id(SharedString::from(format!("unpin-{i}")))
                    .h(px(28.))
                    .px(px(10.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .text_size(px(12.))
                    .text_color(t.muted)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if i < this.data.pins.len() {
                            this.data.pins.remove(i);
                            this.save_vault();
                            cx.notify();
                        }
                    }))
                    .child("Forget"),
            ));
        }
        page = page
            .child(div().h(px(18.)))
            .child(section(&t, "CHANGES RACKLINE MADE"));
        if self.data.changes.is_empty() {
            page = page.child(note(
                &t,
                "No changes yet. Every change keeps a backup on the server.",
            ));
        }
        for ch in self.data.changes.iter().rev().take(12) {
            page = page.child(row(
                &t,
                &format!("{} · {}", ch.server, ch.what),
                &format!("backup: {}", ch.backup),
                mono(&t, ch.when.clone()),
            ));
        }
        page.into_any_element()
    }

    fn shortcuts_page(&self) -> AnyElement {
        let t = self.theme;
        let mut page = div().flex().flex_col();
        for (k, extra, what) in SHORTCUTS {
            page = page.child(row(&t, what, "", kbd(&t, keys_label(k, extra))));
        }
        page.child(row(&t, "Close a preview", "", kbd(&t, "Esc".into())))
            .into_any_element()
    }

    fn privacy_page(&self) -> AnyElement {
        let t = self.theme;
        div()
            .flex()
            .flex_col()
            .child(row(&t, "No account, no telemetry", "Rackline does not phone home. There is nothing to sign in to.", mono(&t, "none sent".into())))
            .child(row(
                &t,
                "Network",
                "SSH to your own servers. The AI agent, when you turn it on, talks only to the endpoint you set.",
                mono(&t, "your servers".into()),
            ))
            .child(row(
                &t,
                "Private keys",
                "Never copied or stored. The vault keeps paths to key files, not keys.",
                mono(&t, "stay in ~/.ssh".into()),
            ))
            .child(row(
                &t,
                "Secrets and the agent",
                "Lines that look like passwords or keys are masked before anything is sent to a model.",
                mono(&t, "masked".into()),
            ))
            .into_any_element()
    }
}

// ------------------------------------------------------------- pieces

fn row(t: &Theme, title: &str, sub: &str, right: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(18.))
        .py(px(14.))
        .border_t_1()
        .border_color(t.glass_line)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(
                    div()
                        .text_size(px(14.))
                        .text_color(t.ink)
                        .child(title.to_string()),
                )
                .when(!sub.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(t.muted)
                            .child(sub.to_string()),
                    )
                }),
        )
        .child(right)
}

fn section(t: &Theme, s: &'static str) -> Div {
    div()
        .pb(px(8.))
        .text_size(px(if t.rack { 10.5 } else { 12. }))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.muted)
        .child(crate::theme::caps(t, s))
}

fn note(t: &Theme, s: &'static str) -> Div {
    div()
        .py(px(12.))
        .border_t_1()
        .border_color(t.glass_line)
        .text_size(px(12.5))
        .text_color(t.faint)
        .child(s)
}

fn mono(t: &Theme, s: String) -> Div {
    div()
        .font_family(MONO)
        .text_size(px(11.5))
        .text_color(t.muted)
        .child(s)
}

fn kbd(t: &Theme, s: String) -> Div {
    div()
        .h(px(26.))
        .px(px(10.))
        .rounded(px(6.))
        .border_1()
        .border_color(t.glass_line)
        .flex()
        .items_center()
        .font_family(MONO)
        .text_size(px(11.5))
        .text_color(t.ink)
        .child(s)
}

fn radio(t: &Theme, on: bool) -> Div {
    div()
        .size(px(16.))
        .rounded_full()
        .border_1()
        .border_color(if on { t.accent } else { t.muted.opacity(0.6) })
        .flex()
        .items_center()
        .justify_center()
        .when(on, |d| {
            d.bg(t.accent)
                .child(div().size(px(6.)).rounded_full().bg(c(0x1A1204)))
        })
}

fn segmented(
    t: &Theme,
    id: &'static str,
    opts: &[(&'static str, bool)],
    cx: &mut Context<Rackline>,
    pick: impl Fn(&mut Rackline, usize, &mut Context<Rackline>) + Clone + 'static,
) -> Div {
    let dark = t.mode == Mode::Dark;
    div()
        .flex()
        .p(px(3.))
        .rounded(px(10.))
        .border_1()
        .border_color(t.glass_line)
        .children(opts.iter().enumerate().map(|(i, (label, on))| {
            let pick = pick.clone();
            div()
                .id(SharedString::from(format!("{id}-{i}")))
                .h(px(28.))
                .px(px(14.))
                .rounded(px(7.))
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(px(12.5))
                .text_color(if *on { t.ink } else { t.muted })
                .when(*on, |d| {
                    d.bg(if dark {
                        hsla(0., 0., 1., 0.07)
                    } else {
                        hsla(0., 0., 0., 0.06)
                    })
                })
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| pick(this, i, cx)))
                .child(*label)
        }))
}

fn font_control(t: &Theme, fpx: f32, cx: &mut Context<Rackline>) -> Div {
    let step = |id: &'static str, ic: &'static str, d: i8, cx: &mut Context<Rackline>| {
        div()
            .id(id)
            .size(px(26.))
            .rounded(px(6.))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.change_settings(cx, |s| {
                    s.terminal_font_px = (s.terminal_font_px as i8 + d).clamp(10, 20) as u8
                });
                // Measure the new cell width on the next frame.
                this.cell_w = 0.;
            }))
            .child(icon(ic, 12., t.muted))
    };
    let minus = step("font-minus", "minus", -1, cx);
    let plus = step("font-plus", "plus", 1, cx);
    div()
        .flex()
        .items_center()
        .gap(px(10.))
        .child(
            div()
                .h(px(34.))
                .px(px(12.))
                .rounded(px(9.))
                .border_1()
                .border_color(t.glass_line)
                .flex()
                .items_center()
                .gap(px(8.))
                .font_family(MONO)
                .text_size(px(fpx))
                .child(div().text_color(t.accent).child("$"))
                .child(div().text_color(t.ink).child("ssh deploy@prod-api-01")),
        )
        .child(
            div()
                .h(px(34.))
                .px(px(4.))
                .rounded(px(9.))
                .border_1()
                .border_color(t.glass_line)
                .flex()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .px(px(8.))
                        .font_family(MONO)
                        .text_size(px(12.))
                        .text_color(t.ink)
                        .child("Geist Mono"),
                )
                .child(minus)
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(12.))
                        .text_color(t.muted)
                        .child(format!("{fpx} px")),
                )
                .child(plus),
        )
}

const CLEAN_ACCENT: u32 = 0x3B82F6;

/// A small picture of each look: a table for Clean, rack units for Server rack.
fn look_preview(rack: bool, dark: bool) -> Div {
    let (bg, row_bg, line, ink, faint) = match (rack, dark) {
        (false, true) => (0x0F1115, 0x171A1F, 0x262B33, 0xC9CED6, 0x4B5260),
        (false, false) => (0xF4F5F7, 0xFFFFFF, 0xE5E7EB, 0x374151, 0xC4C9D1),
        (true, _) => (0x0B0D0E, 0x16191B, 0x060708, 0xE7ECEC, 0x3A4247),
    };
    let dots = [0xF2555A, 0xF2A93B, 0x34C77B, 0x34C77B];
    let mut list = div().flex().flex_col().gap(px(if rack { 4. } else { 0. }));
    for (k, dot) in dots.iter().enumerate() {
        let r = div()
            .h(px(if rack { 20. } else { 22. }))
            .px(px(8.))
            .flex()
            .items_center()
            .gap(px(7.));
        let r = if rack {
            r.rounded(px(3.))
                .bg(c(row_bg))
                .border_1()
                .border_color(c(line))
                .child(div().size(px(4.)).rounded_full().bg(c(0x3A4247)))
                .child(div().size(px(6.)).rounded_full().bg(c(*dot)))
                .child(
                    div()
                        .w(px(40.))
                        .h(px(5.))
                        .rounded(px(2.))
                        .bg(c(ink))
                        .opacity(0.8),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .w(px(34.))
                        .h(px(12.))
                        .rounded(px(2.))
                        .bg(c(0x0A0C0D))
                        .border_1()
                        .border_color(c(*dot).opacity(0.5)),
                )
                .child(div().size(px(4.)).rounded_full().bg(c(0x3A4247)))
        } else {
            r.when(k > 0, |d| d.border_t_1().border_color(c(line)))
                .child(div().size(px(6.)).rounded_full().bg(c(*dot)))
                .child(
                    div()
                        .w(px(44.))
                        .h(px(5.))
                        .rounded(px(2.))
                        .bg(c(ink))
                        .opacity(0.8),
                )
                .child(div().flex_1())
                .child(div().w(px(22.)).h(px(4.)).rounded(px(2.)).bg(c(faint)))
                .child(div().w(px(22.)).h(px(4.)).rounded(px(2.)).bg(c(faint)))
                .child(
                    div()
                        .w(px(14.))
                        .h(px(5.))
                        .rounded(px(2.))
                        .bg(c(*dot))
                        .opacity(0.8),
                )
        };
        list = list.child(r);
    }
    div()
        .rounded(px(8.))
        .overflow_hidden()
        .bg(c(bg))
        .p(px(10.))
        .child(if rack {
            list
        } else {
            div()
                .rounded(px(5.))
                .bg(c(row_bg))
                .border_1()
                .border_color(c(line))
                .overflow_hidden()
                .child(list)
        })
}

/// A small picture of the app in each theme.
fn theme_preview(kind: ThemePref, rack: bool) -> Div {
    div()
        .relative()
        .rounded(px(9.))
        .overflow_hidden()
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, w, _| {
                    let ox = f32::from(b.origin.x);
                    let oy = f32::from(b.origin.y);
                    let wd = f32::from(b.size.width);
                    let h = f32::from(b.size.height);
                    let paint = |w: &mut Window, dark: bool| {
                        let accent = if !rack {
                            c(if dark { 0x4C8DFF } else { 0x2563EB })
                        } else {
                            c(0xFFB224)
                        };
                        let (bg, side, line, card, bar) = if !rack {
                            if dark {
                                (
                                    c(0x0F1115),
                                    c(0x171A1F),
                                    c(0x2A2F37),
                                    c(0x171A1F),
                                    c(0xE6E8EC),
                                )
                            } else {
                                (
                                    c(0xF4F5F7),
                                    c(0xFFFFFF),
                                    c(0xE5E7EB),
                                    c(0xFFFFFF),
                                    c(0x111827),
                                )
                            }
                        } else if dark {
                            (
                                c(0x0B0D0E),
                                c(0x111416),
                                c(0x242A2E),
                                c(0x1A1512),
                                c(0xE8E4DC),
                            )
                        } else {
                            (
                                c(0xF6F1E8),
                                c(0xEEE8DD),
                                c(0xDDD5C6),
                                c(0xFFFFFF),
                                c(0x1E2124),
                            )
                        };
                        w.paint_quad(fill(b, bg));
                        w.paint_quad(fill(
                            Bounds::new(point(px(ox + 8.), px(oy)), size(px(wd * 0.2), px(h))),
                            side,
                        ));
                        for k in 0..3 {
                            let r = Bounds::new(
                                point(px(ox + 14.), px(oy + 12. + k as f32 * 13.)),
                                size(px(wd * 0.2 - 12.), px(8.)),
                            );
                            w.paint_quad(
                                fill(r, if k == 0 { accent.opacity(0.35) } else { line })
                                    .corner_radii(px(3.)),
                            );
                        }
                        let x0 = ox + 8. + wd * 0.2 + 12.;
                        w.paint_quad(
                            fill(
                                Bounds::new(
                                    point(px(x0), px(oy + 12.)),
                                    size(px(wd * 0.38), px(7.)),
                                ),
                                bar,
                            )
                            .corner_radii(px(4.)),
                        );
                        let main = Bounds::new(
                            point(px(x0), px(oy + 28.)),
                            size(px(wd * 0.48), px(h - 40.)),
                        );
                        w.paint_quad(
                            fill(main, card)
                                .corner_radii(px(5.))
                                .border_widths(px(1.))
                                .border_color(accent.opacity(0.55)),
                        );
                        let col = Bounds::new(
                            point(px(x0 + wd * 0.48 + 10.), px(oy + 28.)),
                            size(px(wd - (x0 - ox) - wd * 0.48 - 18.), px(h - 40.)),
                        );
                        w.paint_quad(
                            fill(col, if dark { side } else { card }).corner_radii(px(5.)),
                        );
                    };
                    match kind {
                        ThemePref::Dark => paint(w, true),
                        ThemePref::Light => paint(w, false),
                        ThemePref::System => {
                            paint(w, false);
                            // Dark on the right of a diagonal.
                            let mut p = PathBuilder::fill();
                            p.move_to(point(px(ox + wd * 0.62), px(oy)));
                            p.line_to(point(px(ox + wd), px(oy)));
                            p.line_to(point(px(ox + wd), px(oy + h)));
                            p.line_to(point(px(ox + wd * 0.38), px(oy + h)));
                            p.close();
                            if let Ok(path) = p.build() {
                                w.paint_path(path, c(if rack { 0x0E1012 } else { 0x0F1115 }));
                            }
                        }
                    }
                },
            )
            .absolute()
            .inset_0()
            .size_full(),
        )
        .when(kind == ThemePref::System, |d| {
            d.child(
                div()
                    .absolute()
                    .left(relative(0.5))
                    .top(px(50.))
                    .ml(px(-34.))
                    .h(px(28.))
                    .w(px(68.))
                    .rounded_full()
                    .bg(c(0x1A1F22))
                    .border_1()
                    .border_color(c(0x2E3438))
                    .flex()
                    .items_center()
                    .justify_around()
                    .child(icon("sun", 13., c(0xFFC24D)))
                    .child(icon("moon", 13., c(0xE8E4DC))),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::{keys_label, SHORTCUTS};

    #[test]
    fn shortcut_labels() {
        let l = keys_label("n", false);
        assert!(l.ends_with('N'));
        assert_eq!(SHORTCUTS.len(), 5);
    }
}
