//! The Clean look's workspace frame: the sidebar's navigation and footer,
//! and the header with tabs above a server's own screens.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::Severity;

use crate::fleet::Scan;
use crate::server::{btn, group_of, ring, Btn};
use crate::theme::MONO;
use crate::{icon, Rackline, Screen};

impl Rackline {
    /// Fleet-wide places, at the top of the sidebar.
    pub fn workspace_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let critical: usize = self
            .fleet
            .iter()
            .flat_map(|u| u.assessment.findings.iter())
            .filter(|f| f.severity == Severity::Critical)
            .count();
        let no_backup = self
            .fleet
            .iter()
            .filter(|u| u.facts.backups == rackline_core::Backups::None)
            .count();
        let item = |id: &'static str,
                    ic: &'static str,
                    label: &'static str,
                    target: Screen,
                    badge: Option<(usize, Hsla)>,
                    cx: &mut Context<Self>| {
            let on = self.screen == target;
            div()
                .id(id)
                .h(px(32.))
                .px(px(10.))
                .rounded(px(7.))
                .flex()
                .items_center()
                .gap(px(10.))
                .cursor_pointer()
                .map(|d| {
                    if on {
                        d.bg(t.accent_soft)
                    } else {
                        d.hover(move |d| d.bg(t.glass_line))
                    }
                })
                .child(icon(ic, 15., if on { t.accent } else { t.muted }))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.))
                        .font_weight(if on {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .text_color(if on { t.ink } else { t.muted })
                        .child(label),
                )
                .when_some(badge.filter(|(n, _)| *n > 0), |d, (n, col)| {
                    d.child(
                        div()
                            .px(px(6.))
                            .rounded_full()
                            .bg(col.opacity(0.14))
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(col)
                            .child(n.to_string()),
                    )
                })
                .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| this.go(target, w, cx)))
        };
        div()
            .flex()
            .flex_col()
            .gap(px(1.))
            .pb(px(12.))
            .mb(px(10.))
            .border_b_1()
            .border_color(t.glass_line)
            .child(item(
                "nav-overview",
                "gauge",
                "Overview",
                Screen::Rack,
                None,
                cx,
            ))
            .child(item(
                "nav-findings",
                "shield-half",
                "Findings",
                Screen::Security,
                Some((critical, t.danger)),
                cx,
            ))
            .child(item(
                "nav-backups",
                "database-backup",
                "Backups",
                Screen::Backups,
                Some((no_backup, t.warn)),
                cx,
            ))
            .child(item(
                "nav-keys",
                "key-round",
                "Keys & access",
                Screen::Keys,
                None,
                cx,
            ))
            .child(item(
                "nav-agent",
                "bot",
                "AI agent",
                Screen::Agent,
                None,
                cx,
            ))
    }

    /// Vault lock countdown and Settings, at the bottom of the sidebar.
    pub fn workspace_footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let left = self.lock_in_min();
        let total = self.data.settings.lock_after_min.max(1);
        let on = self.screen == Screen::Settings;
        div()
            .mt(px(12.))
            .pt(px(12.))
            .border_t_1()
            .border_color(t.glass_line)
            .flex()
            .items_center()
            .gap(px(10.))
            .child(
                div()
                    .relative()
                    .flex_none()
                    .size(px(28.))
                    .child(
                        ring(left as f32 / total as f32, t.ok, t.ok, t.glass_line, 3.).size_full(),
                    )
                    .child(
                        div()
                            .absolute()
                            .inset_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("lock", 11., t.muted)),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.ink)
                            .child("Vault unlocked"),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(t.faint)
                            .child(format!("Locks in {left} min")),
                    ),
            )
            .child(
                div()
                    .id("nav-settings")
                    .size(px(30.))
                    .rounded(px(7.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .when(on, |d| d.bg(t.accent_soft))
                    .hover(move |d| d.bg(t.glass_line))
                    .child(icon("settings", 15., if on { t.accent } else { t.muted }))
                    .on_click(
                        cx.listener(|this, _: &ClickEvent, w, cx| this.go(Screen::Settings, w, cx)),
                    ),
            )
    }

    /// The selected server's name, state and actions, with its tabs.
    pub fn workspace_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let i = self.selected;
        let u = &self.fleet[i];
        let pending = matches!(u.scan, Scan::Pending);
        let (label, col) = match (&u.scan, u.status()) {
            (Scan::Pending, _) => ("Checking".to_string(), t.faint),
            (Scan::Failed(_), _) => ("Offline".to_string(), t.danger),
            (_, Severity::Critical) => {
                (format!("Score {} · Critical", u.assessment.score), t.danger)
            }
            (_, Severity::Warning) => (format!("Score {} · Warning", u.assessment.score), t.warn),
            (_, Severity::Info) => (format!("Score {} · Healthy", u.assessment.score), t.ok),
        };
        let mut where_ = Vec::new();
        if let Some(l) = &u.server.label {
            where_.push(l.clone());
        }
        where_.push(format!("{}@{}", u.server.user, u.server.host));
        if u.is_demo() {
            where_.push("demo data".into());
        }
        let fixes = u
            .assessment
            .findings
            .iter()
            .filter(|f| f.severity != Severity::Info)
            .count();

        let tab = |id: &'static str, label: &'static str, s: Screen, cx: &mut Context<Self>| {
            let on = self.screen == s;
            div()
                .id(id)
                .h(px(38.))
                .flex()
                .items_center()
                .border_b_2()
                .border_color(if on { t.accent } else { hsla(0., 0., 0., 0.) })
                .text_size(px(13.))
                .font_weight(if on {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(if on { t.ink } else { t.muted })
                .cursor_pointer()
                .hover(move |d| d.text_color(t.ink))
                .child(label)
                .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| this.go(s, w, cx)))
        };

        div()
            .flex()
            .flex_col()
            .border_b_1()
            .border_color(t.glass_line)
            .mb(px(18.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.))
                                    .text_size(px(12.))
                                    .text_color(t.muted)
                                    .child(
                                        div()
                                            .id("crumb-overview")
                                            .cursor_pointer()
                                            .hover(move |d| d.text_color(t.accent))
                                            .child("Overview")
                                            .on_click(cx.listener(
                                                |this, _: &ClickEvent, w, cx| {
                                                    this.go(Screen::Rack, w, cx)
                                                },
                                            )),
                                    )
                                    .child(icon("chevron-right", 12., t.faint))
                                    .child(group_of(u))
                                    .child(icon("chevron-right", 12., t.faint))
                                    .child(div().text_color(t.ink).child(u.server.name.clone())),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(12.))
                                    .mt(px(2.))
                                    .child(
                                        div()
                                            .text_size(px(26.))
                                            .line_height(px(34.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.ink)
                                            .child(u.server.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .h(px(24.))
                                            .px(px(10.))
                                            .rounded_full()
                                            .bg(col.opacity(0.12))
                                            .border_1()
                                            .border_color(col.opacity(0.25))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.))
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(col)
                                            .child(div().size(px(6.)).rounded_full().bg(col))
                                            .child(label),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .font_family(MONO)
                                            .text_size(px(11.5))
                                            .text_color(t.faint)
                                            .truncate()
                                            .child(where_.join(" · ")),
                                    ),
                            ),
                    )
                    .when(self.screen != Screen::Terminal, |d| {
                        d.child(
                            btn(&t, "ws-term", "Open terminal", Btn::Secondary).on_click(
                                cx.listener(|this, _: &ClickEvent, w, cx| {
                                    this.go(Screen::Terminal, w, cx)
                                }),
                            ),
                        )
                    })
                    .when(fixes > 0 && !pending, |d| {
                        d.child(
                            btn(
                                &t,
                                "ws-fix",
                                if fixes == 1 {
                                    "Fix 1 issue".to_string()
                                } else {
                                    format!("Fix {fixes} issues")
                                },
                                Btn::Primary,
                            )
                            .on_click(cx.listener(
                                |this, _: &ClickEvent, w, cx| this.go(Screen::Security, w, cx),
                            )),
                        )
                    }),
            )
            .child(
                div()
                    .mt(px(12.))
                    .flex()
                    .gap(px(24.))
                    .child(tab("ws-overview", "Overview", Screen::Dashboard, cx))
                    .child(tab("ws-terminal", "Terminal", Screen::Terminal, cx))
                    .child(tab("ws-files", "Files", Screen::Files, cx))
                    .child(div().flex_1())
                    .child(
                        div()
                            .self_center()
                            .font_family(MONO)
                            .text_size(px(11.))
                            .text_color(t.faint)
                            .child(format!("port {}", u.server.port)),
                    ),
            )
    }
}
