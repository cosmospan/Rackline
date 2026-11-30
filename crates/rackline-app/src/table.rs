//! The servers table: the Clean look's main view of the fleet, and the
//! "Table" option on the Server rack look. One row per server with its
//! health, address, load and the most important thing to look at.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::{Backups, Severity};

use crate::fleet::{Scan, Unit};
use crate::server::{glass, group_of, ring};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline, Screen};

/// Column widths, shared by the header and every row.
const W_TILE: f32 = 30.;
const W_STATUS: f32 = 84.;
const W_METER: f32 = 62.;
const W_SCORE: f32 = 44.;

fn sev(t: &Theme, s: Severity) -> Hsla {
    match s {
        Severity::Critical => t.danger,
        Severity::Warning => t.warn,
        Severity::Info => t.ok,
    }
}

/// "CERT EXPIRED 2D" → "Cert expired 2d".
fn sentence(s: &str) -> String {
    let low = s.to_lowercase();
    let mut ch = low.chars();
    match ch.next() {
        Some(f) => f.to_uppercase().collect::<String>() + ch.as_str(),
        None => String::new(),
    }
}

/// The one line that says what needs attention on a server.
fn top_issue(u: &Unit) -> (String, Option<Severity>) {
    match &u.scan {
        Scan::Pending => ("Checking…".into(), None),
        Scan::Failed(_) => ("Can't connect".into(), Some(Severity::Critical)),
        _ => match u.assessment.findings.first() {
            Some(f) => {
                let more = u.assessment.findings.len() - 1;
                let mut s = sentence(&f.lcd);
                if more > 0 {
                    s.push_str(&format!(" · +{more} more"));
                }
                (s, Some(f.severity))
            }
            None => ("No issues".into(), None),
        },
    }
}

/// A small horizontal bar with the number beside it.
fn meter(t: &Theme, v: Option<u8>) -> Div {
    let cell = div()
        .w(px(W_METER))
        .flex_none()
        .flex()
        .items_center()
        .gap(px(7.));
    let Some(v) = v else {
        return cell.child(div().text_size(px(12.)).text_color(t.faint).child("—"));
    };
    let col = if v >= 90 {
        t.danger
    } else if v >= 75 {
        t.warn
    } else {
        t.accent
    };
    cell.child(
        div()
            .w(px(26.))
            .h(px(4.))
            .rounded_full()
            .bg(t.glass_line)
            .child(
                div()
                    .h_full()
                    .rounded_full()
                    .w(relative(v as f32 / 100.))
                    .bg(col),
            ),
    )
    .child(
        div()
            .font_family(MONO)
            .text_size(px(11.))
            .text_color(t.muted)
            .child(format!("{v}%")),
    )
}

/// Short provider code for the row tile: "HETZNER · FRA1" → "HZ".
fn provider_code(u: &Unit) -> String {
    let p = u
        .server
        .label
        .as_deref()
        .and_then(|l| l.split(" · ").next())
        .unwrap_or(&u.server.name)
        .trim()
        .to_uppercase();
    match p.as_str() {
        "HETZNER" => "HZ".into(),
        "DIGITALOCEAN" => "DO".into(),
        _ => p.chars().filter(|c| c.is_alphanumeric()).take(2).collect(),
    }
}

/// A steady tint per provider so tiles are easy to tell apart.
fn provider_hue(code: &str) -> f32 {
    let h: u32 = code.bytes().map(u32::from).sum();
    [0.60, 0.53, 0.75, 0.45, 0.86][(h % 5) as usize]
}

fn tile(t: &Theme, code: String) -> Div {
    let hue = provider_hue(&code);
    let dark = t.mode == Mode::Dark;
    div()
        .flex_none()
        .size(px(W_TILE))
        .rounded(px(8.))
        .bg(hsla(hue, 0.6, 0.55, if dark { 0.16 } else { 0.12 }))
        .border_1()
        .border_color(hsla(hue, 0.6, 0.55, 0.28))
        .flex()
        .items_center()
        .justify_center()
        .font_family(MONO)
        .text_size(px(10.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(hsla(hue, 0.7, if dark { 0.74 } else { 0.38 }, 1.))
        .child(code)
}

/// "Critical", "Warning" or "Healthy" as a soft pill with a dot.
fn status_pill(t: &Theme, u: &Unit) -> Div {
    let (label, col) = match (&u.scan, u.status()) {
        (Scan::Pending, _) => ("Checking", t.faint),
        (Scan::Failed(_), _) => ("Offline", t.danger),
        (_, Severity::Critical) => ("Critical", t.danger),
        (_, Severity::Warning) => ("Warning", t.warn),
        (_, Severity::Info) => ("Healthy", t.ok),
    };
    div().w(px(W_STATUS)).flex_none().flex().child(
        div()
            .flex()
            .items_center()
            .gap(px(6.))
            .h(px(22.))
            .px(px(8.))
            .rounded_full()
            .bg(col.opacity(0.12))
            .border_1()
            .border_color(col.opacity(0.25))
            .text_size(px(11.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(col)
            .child(div().size(px(6.)).rounded_full().bg(col))
            .child(label),
    )
}

/// The body of a summary tile: label, big value, a line under it.
fn kpi_text(t: &Theme, label: &'static str, value: String, value_px: f32, sub: String) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .child(div().text_size(px(11.5)).text_color(t.muted).child(label))
        .child(
            div()
                .text_size(px(value_px))
                .line_height(px(value_px + 6.))
                .whitespace_nowrap()
                .truncate()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.ink)
                .child(value),
        )
        .child(
            div()
                .text_size(px(11.5))
                .text_color(t.faint)
                .truncate()
                .child(sub),
        )
}

fn kpi_card(t: &Theme) -> Div {
    glass(t)
        .flex_1()
        .min_w_0()
        .px(px(16.))
        .py(px(14.))
        .flex()
        .items_center()
        .gap(px(14.))
}

/// One tile in the summary strip above the table.
fn kpi(
    t: &Theme,
    ic: &'static str,
    col: Hsla,
    label: &'static str,
    value: String,
    sub: String,
) -> Div {
    kpi_card(t)
        .child(
            div()
                .flex_none()
                .size(px(40.))
                .rounded(px(10.))
                .bg(col.opacity(0.12))
                .border_1()
                .border_color(col.opacity(0.22))
                .flex()
                .items_center()
                .justify_center()
                .child(icon(ic, 18., col)),
        )
        .child(kpi_text(t, label, value, 24., sub))
}

fn head(t: &Theme, label: &'static str, w: Option<f32>) -> Div {
    let d = div()
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.muted)
        .child(label);
    match w {
        Some(w) => d.w(px(w)).flex_none(),
        None => d.flex_1().min_w_0(),
    }
}

impl Rackline {
    /// Four numbers that sum up the fleet, above the table.
    pub fn fleet_summary(&self) -> Div {
        let t = self.theme;
        let n = self.fleet.len();
        let scores: Vec<u32> = self
            .fleet
            .iter()
            .filter(|u| !matches!(u.scan, Scan::Pending | Scan::Failed(_)))
            .map(|u| u.assessment.score as u32)
            .collect();
        let avg = (!scores.is_empty()).then(|| scores.iter().sum::<u32>() / scores.len() as u32);
        let count = |s: Severity| self.fleet.iter().filter(|u| u.status() == s).count();
        let (crit, warn) = (count(Severity::Critical), count(Severity::Warning));
        let updates: u32 = self
            .fleet
            .iter()
            .filter_map(|u| u.facts.updates_pending)
            .sum();
        let security: u32 = self
            .fleet
            .iter()
            .filter_map(|u| u.facts.security_updates)
            .sum();
        let no_backup = self
            .fleet
            .iter()
            .filter(|u| u.facts.backups == Backups::None)
            .count();

        let (health_col, verdict) = match avg {
            Some(a) if a >= 90 => (t.ok, "Looking good"),
            Some(a) if a >= 70 => (t.warn, "Needs some care"),
            Some(_) => (t.danger, "At risk"),
            None => (t.faint, "Checking…"),
        };
        let health = kpi_card(&t)
            .child(
                div()
                    .relative()
                    .flex_none()
                    .size(px(48.))
                    .child(
                        ring(
                            avg.unwrap_or(0) as f32 / 100.,
                            health_col,
                            health_col,
                            t.glass_line,
                            5.,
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
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(avg.map_or("—".to_string(), |a| a.to_string())),
                    ),
            )
            .child(kpi_text(
                &t,
                "Fleet health",
                verdict.to_string(),
                15.,
                format!(
                    "Average score of {n} server{}",
                    if n == 1 { "" } else { "s" }
                ),
            ));

        div()
            .flex()
            .gap(px(14.))
            .child(health)
            .child(kpi(
                &t,
                "triangle-alert",
                if crit > 0 { t.danger } else { t.ok },
                "Need attention",
                (crit + warn).to_string(),
                format!("{crit} critical · {warn} warning"),
            ))
            .child(kpi(
                &t,
                "package-check",
                t.accent,
                "Pending updates",
                updates.to_string(),
                format!("{security} security"),
            ))
            .child(kpi(
                &t,
                "database-backup",
                if no_backup > 0 { t.warn } else { t.ok },
                "Without backups",
                no_backup.to_string(),
                if no_backup == 0 {
                    "Every server has a backup job".into()
                } else {
                    format!("of {n} servers")
                },
            ))
    }

    pub fn fleet_table(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let header = div()
            .h(px(38.))
            .px(px(16.))
            .flex()
            .items_center()
            .gap(px(12.))
            .bg(t.glass_line.opacity(0.35))
            .border_b_1()
            .border_color(t.glass_line)
            .child(head(&t, "Server", None).pl(px(W_TILE + 12.)))
            .child(head(&t, "Status", Some(W_STATUS)))
            .child(head(&t, "CPU", Some(W_METER)))
            .child(head(&t, "Memory", Some(W_METER)))
            .child(head(&t, "Disk", Some(W_METER)))
            .child(head(&t, "Score", Some(W_SCORE)))
            .child(head(&t, "Needs attention", None).min_w(px(130.)));

        let rows = self.fleet.iter().enumerate().map(|(i, u)| {
            let on = i == self.selected;
            let status = u.status();
            let pending = matches!(u.scan, Scan::Pending);
            let (issue, issue_sev) = top_issue(u);
            let score = match u.scan {
                Scan::Pending | Scan::Failed(_) => "—".to_string(),
                _ => u.assessment.score.to_string(),
            };
            let addr = if u.server.port == 22 {
                u.server.host.clone()
            } else {
                format!("{}:{}", u.server.host, u.server.port)
            };
            let sub = format!("{addr} · {}", group_of(u));
            div()
                .id(SharedString::from(format!("row-{i}")))
                .relative()
                .h(px(56.))
                .px(px(16.))
                .flex()
                .items_center()
                .gap(px(12.))
                .border_b_1()
                .border_color(t.glass_line)
                .cursor_pointer()
                .map(|d| {
                    if on {
                        d.bg(t.accent_soft).child(
                            div()
                                .absolute()
                                .left_0()
                                .top_0()
                                .bottom_0()
                                .w(px(2.))
                                .bg(t.accent),
                        )
                    } else {
                        d.hover(move |d| d.bg(t.glass_line.opacity(0.5)))
                    }
                })
                .child(tile(&t, provider_code(u)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div().flex().items_center().gap(px(6.)).child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.ink)
                                    .truncate()
                                    .child(u.server.name.clone()),
                            ),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.5))
                                .text_color(t.faint)
                                .truncate()
                                .child(sub),
                        ),
                )
                .child(status_pill(&t, u))
                .child(meter(&t, u.cpu_pct))
                .child(meter(&t, u.facts.mem_used_pct))
                .child(meter(&t, u.facts.disk_used_pct))
                .child({
                    let col = if pending { t.faint } else { sev(&t, status) };
                    div().w(px(W_SCORE)).flex_none().child(
                        div()
                            .w(px(36.))
                            .h(px(22.))
                            .rounded(px(6.))
                            .bg(col.opacity(0.12))
                            .flex()
                            .items_center()
                            .justify_center()
                            .font_family(MONO)
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(col)
                            .child(score),
                    )
                })
                .child(
                    div()
                        .flex_1()
                        .min_w(px(130.))
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .when_some(issue_sev, |d, s| {
                            d.child(icon(
                                if s == Severity::Info {
                                    "info"
                                } else {
                                    "triangle-alert"
                                },
                                12.,
                                sev(&t, s),
                            ))
                        })
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(if issue_sev.is_some() { t.ink } else { t.muted })
                                .truncate()
                                .child(issue),
                        ),
                )
                .on_click(cx.listener(move |this, ev: &ClickEvent, w, cx| {
                    this.selected = i;
                    if ev.click_count() >= 2 {
                        this.go(Screen::Dashboard, w, cx);
                    }
                    cx.notify();
                }))
        });

        let empty = self.fleet.is_empty();
        glass(&t)
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(header)
            .child(div().id("fleet-rows").overflow_y_scroll().children(rows))
            .child(
                div()
                    .id("table-add")
                    .h(px(46.))
                    .px(px(16.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .text_size(px(12.5))
                    .text_color(t.accent)
                    .cursor_pointer()
                    .hover(|d| d.underline())
                    .child(icon("plus", 14., t.accent))
                    .child(if empty {
                        "Add your first server"
                    } else {
                        "Add a server"
                    })
                    .on_click(
                        cx.listener(|this, _: &ClickEvent, window, cx| this.start_add(window, cx)),
                    ),
            )
            .into_any_element()
    }
}
