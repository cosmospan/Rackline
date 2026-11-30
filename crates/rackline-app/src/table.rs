//! The servers table: the Clean look's main view of the fleet, and the
//! "Table" option on the Server rack look. One row per server with its
//! health, address, load and the most important thing to look at.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::Severity;

use crate::fleet::{Scan, Unit};
use crate::server::{glass, group_of};
use crate::theme::{Theme, MONO};
use crate::{icon, Rackline, Screen};

/// Column widths, shared by the header and every row.
const W_STATUS: f32 = 28.;
const W_ADDR: f32 = 116.;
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
    pub fn fleet_table(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let header = div()
            .h(px(36.))
            .px(px(14.))
            .flex()
            .items_center()
            .gap(px(12.))
            .border_b_1()
            .border_color(t.glass_line)
            .child(head(&t, "", Some(W_STATUS - 12.)))
            .child(head(&t, "Name", None))
            .child(head(&t, "Address", Some(W_ADDR)))
            .child(head(&t, "CPU", Some(W_METER)))
            .child(head(&t, "Memory", Some(W_METER)))
            .child(head(&t, "Disk", Some(W_METER)))
            .child(head(&t, "Score", Some(W_SCORE)))
            .child(head(&t, "Needs attention", None).min_w(px(130.)));

        let rows = self.fleet.iter().enumerate().map(|(i, u)| {
            let on = i == self.selected;
            let status = u.status();
            let pending = matches!(u.scan, Scan::Pending);
            let dot = if pending { t.faint } else { sev(&t, status) };
            let (issue, issue_sev) = top_issue(u);
            let score = match u.scan {
                Scan::Pending | Scan::Failed(_) => "—".to_string(),
                _ => u.assessment.score.to_string(),
            };
            let sub = match &u.server.label {
                Some(l) => format!("{} · {l}", group_of(u)),
                None => group_of(u).to_string(),
            };
            let addr = if u.server.port == 22 {
                u.server.host.clone()
            } else {
                format!("{}:{}", u.server.host, u.server.port)
            };
            div()
                .id(SharedString::from(format!("row-{i}")))
                .relative()
                .h(px(52.))
                .px(px(14.))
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
                .child(
                    div()
                        .w(px(W_STATUS - 12.))
                        .flex_none()
                        .child(div().size(px(8.)).rounded_full().bg(dot)),
                )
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
                                .text_size(px(11.))
                                .text_color(t.faint)
                                .truncate()
                                .child(sub),
                        ),
                )
                .child(
                    div()
                        .w(px(W_ADDR))
                        .flex_none()
                        .font_family(MONO)
                        .text_size(px(11.5))
                        .text_color(t.muted)
                        .truncate()
                        .child(addr),
                )
                .child(meter(&t, u.cpu_pct))
                .child(meter(&t, u.facts.mem_used_pct))
                .child(meter(&t, u.facts.disk_used_pct))
                .child(
                    div()
                        .w(px(W_SCORE))
                        .flex_none()
                        .font_family(MONO)
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(if pending { t.faint } else { sev(&t, status) })
                        .child(score),
                )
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
                    .h(px(44.))
                    .px(px(14.))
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
