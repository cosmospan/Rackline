//! The rack: a server cabinet where every server is a faceplate.
//!
//! Visual language from the Doop design "03 · All servers": steel rails with
//! punched holes and U numbers, faceplates with handles, thumbscrews, drive
//! bays, a vent grille, DSK/RAM meters, an LCD with the score and the worst
//! finding, and NIC link lights that glow red for risky open ports.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::Severity;

use crate::fleet::{Scan, Unit};
use crate::theme::{Theme, MONO};

pub const UNIT_H: f32 = 52.0;
const GAP: f32 = 6.0;

pub fn sev_color(t: &Theme, s: Severity) -> Hsla {
    match s {
        Severity::Critical => t.danger,
        Severity::Warning => t.warn,
        Severity::Info => t.ok,
    }
}

fn pct_color(t: &Theme, v: u8) -> Hsla {
    if v >= 85 {
        t.danger
    } else if v >= 70 {
        t.warn
    } else {
        t.ok
    }
}

fn glow(color: Hsla, blur: f32) -> BoxShadow {
    BoxShadow {
        color,
        offset: point(px(0.), px(0.)),
        blur_radius: px(blur),
        spread_radius: px(0.),
        inset: false,
    }
}

fn drop(blur: f32, y: f32, a: f32) -> BoxShadow {
    BoxShadow {
        color: hsla(0., 0., 0., a),
        offset: point(px(0.), px(y)),
        blur_radius: px(blur),
        spread_radius: px(0.),
        inset: false,
    }
}

pub fn led(color: Hsla, size: f32) -> Div {
    div()
        .size(px(size))
        .rounded_full()
        .bg(color)
        .shadow(vec![glow(color, 8.)])
}

fn thumbscrew(t: &Theme) -> Div {
    div()
        .flex_none()
        .size(px(9.))
        .rounded_full()
        .bg(linear_gradient(
            150.,
            linear_color_stop(rgb(0x8D969B), 0.),
            linear_color_stop(t.steel_hi, 1.),
        ))
        .shadow(vec![drop(1., 1., 0.9)])
        .flex()
        .items_center()
        .justify_center()
        .child(div().w(px(5.)).h(px(1.)).bg(rgb(0x111111)))
}

fn handle(t: &Theme, h: f32) -> Div {
    div()
        .flex_none()
        .w(px(10.))
        .h(px(h - 14.))
        .rounded(px(4.))
        .bg(linear_gradient(
            90.,
            linear_color_stop(rgb(0x3A4045), 0.),
            linear_color_stop(t.steel_lo, 1.),
        ))
        .border_1()
        .border_color(hsla(0., 0., 1., 0.08))
        .shadow(vec![drop(2., 1., 0.9)])
}

fn bay(t: &Theme, lit: Option<Hsla>) -> Div {
    div()
        .relative()
        .w(px(18.))
        .h(px(34.))
        .rounded(px(3.))
        .bg(t.steel_lo)
        .border_1()
        .border_color(hsla(0., 0., 1., 0.07))
        .flex()
        .flex_col()
        .gap(px(2.))
        .pt(px(3.))
        .px(px(3.))
        .children((0..5).map(|_| div().h(px(2.)).w_full().bg(hsla(0., 0., 0., 0.7))))
        .child(
            div()
                .absolute()
                .left(px(5.))
                .bottom(px(3.))
                .w(px(6.))
                .h(px(3.))
                .rounded(px(1.))
                .bg(lit.unwrap_or(rgb(0x2A3034).into()))
                .when_some(lit, |d, c| d.shadow(vec![glow(c, 5.)])),
        )
}

fn vent(t: &Theme, rows: usize) -> Div {
    div()
        .flex_1()
        .min_w(px(16.))
        .h(px(rows as f32 * 7. + 4.))
        .rounded(px(4.))
        .bg(t.steel)
        .overflow_hidden()
        .p(px(2.))
        .flex()
        .flex_col()
        .gap(px(3.))
        .children((0..rows).map(|_| {
            div()
                .flex()
                .gap(px(3.))
                .children((0..24).map(|_| div().flex_none().size(px(4.)).rounded_full().bg(t.hole)))
        }))
}

fn meter(t: &Theme, label: &'static str, v: Option<u8>) -> Div {
    let v = v.unwrap_or(0);
    let col = pct_color(t, v);
    div()
        .flex()
        .items_center()
        .gap(px(5.))
        .font_family(MONO)
        .text_size(px(8.5))
        .text_color(t.faint)
        .child(div().w(px(20.)).child(label))
        .child(
            div()
                .flex_1()
                .h(px(4.))
                .rounded(px(2.))
                .bg(hsla(0., 0., 0., 0.6))
                .overflow_hidden()
                .child(div().h_full().w(relative(v as f32 / 100.)).bg(col)),
        )
        .child(
            div()
                .w(px(16.))
                .flex()
                .justify_end()
                .text_color(if v >= 70 { col } else { t.muted })
                .child(v.to_string()),
        )
}

/// Squeeze an error into the LCD's 22 upper-case characters.
fn lcd_text(why: &str) -> String {
    let w = why.to_lowercase();
    let short = if w.contains("changed") {
        "HOST KEY CHANGED"
    } else if w.contains("known_hosts") {
        "HOST KEY UNKNOWN"
    } else if w.contains("authenticate") {
        "KEY NOT ACCEPTED"
    } else if w.contains("timed out") {
        "TIMED OUT"
    } else {
        "CHECK FAILED"
    };
    short.to_string()
}

fn lcd(t: &Theme, u: &Unit) -> Div {
    let col = sev_color(t, u.status());
    let (l1, l2) = match (
        &u.scan,
        u.assessment.findings.first(),
        u.assessment.findings.get(1),
    ) {
        (Scan::Pending, ..) => ("SCANNING…".to_string(), "READ-ONLY CHECK".to_string()),
        (Scan::Failed(why), ..) => ("NO CONNECTION".to_string(), lcd_text(why)),
        (_, Some(a), Some(b)) => (a.lcd.clone(), b.lcd.clone()),
        (_, Some(a), None) => (a.lcd.clone(), "1 ISSUE".to_string()),
        _ => ("ALL GOOD".to_string(), "NOTHING TO FIX".to_string()),
    };
    let score = match u.scan {
        Scan::Pending | Scan::Failed(_) => "--".to_string(),
        _ => u.assessment.score.to_string(),
    };
    div()
        .flex_none()
        .w(px(172.))
        .h(px(34.))
        .px(px(9.))
        .rounded(px(4.))
        .bg(col.opacity(0.07))
        .border_1()
        .border_color(hsla(0., 0., 0., 0.9))
        .shadow(vec![BoxShadow {
            color: col.opacity(0.25),
            offset: point(px(0.), px(0.)),
            blur_radius: px(10.),
            spread_radius: px(-4.),
            inset: false,
        }])
        .flex()
        .items_center()
        .gap(px(9.))
        .font_family(MONO)
        .text_color(col)
        .child(
            div()
                .text_size(px(20.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(score),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .text_size(px(8.5))
                .overflow_hidden()
                .child(div().whitespace_nowrap().child(l1))
                .child(div().whitespace_nowrap().opacity(0.65).child(l2)),
        )
}

fn nics(t: &Theme, u: &Unit) -> Div {
    div()
        .flex_none()
        .w(px(89.))
        .flex()
        .flex_wrap()
        .gap(px(3.))
        .children(
            u.facts
                .open_ports
                .iter()
                .filter(|p| p.public)
                .take(4)
                .map(|p| {
                    let bad = ![22, 80, 443].contains(&p.port);
                    let link = if bad { t.danger } else { t.ok };
                    div()
                        .relative()
                        .w(px(20.))
                        .h(px(16.))
                        .rounded(px(2.))
                        .bg(t.hole)
                        .border_1()
                        .border_color(if bad {
                            t.danger.opacity(0.6)
                        } else {
                            hsla(0., 0., 1., 0.1)
                        })
                        .flex()
                        .items_end()
                        .justify_center()
                        .font_family(MONO)
                        .text_size(px(6.5))
                        .text_color(if bad { t.danger } else { t.muted })
                        .child(
                            div()
                                .absolute()
                                .top(px(2.))
                                .left(px(3.))
                                .w(px(4.))
                                .h(px(3.))
                                .rounded(px(1.))
                                .bg(link)
                                .shadow(vec![glow(link, 4.)]),
                        )
                        .child(p.port.to_string())
                }),
        )
}

/// One server faceplate. `pulled` slides it out of the rack and lights its edge.
pub fn faceplate(t: &Theme, u: &Unit, pulled: bool) -> Div {
    let h = UNIT_H * u.height_u as f32 + GAP * (u.height_u as f32 - 1.);
    let status = sev_color(t, u.status());
    let bays_lit: Vec<Option<Hsla>> = {
        let n = if u.height_u > 1 { 8 } else { 4 };
        let mut v: Vec<Option<Hsla>> = (0..n)
            .map(|i| (i < 2 || u.height_u > 1).then_some(t.ok))
            .collect();
        if !u.facts.failed_units.is_empty() {
            v[0] = Some(t.danger);
        } else if u.facts.disk_used_pct.unwrap_or(0) >= 70 {
            v[0] = Some(t.warn);
        }
        v
    };

    let bays = if u.height_u > 1 {
        div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(px(3.))
            .child(
                div()
                    .flex()
                    .gap(px(3.))
                    .children(bays_lit[..4].iter().map(|c| bay(t, *c))),
            )
            .child(
                div()
                    .flex()
                    .gap(px(3.))
                    .children(bays_lit[4..].iter().map(|c| bay(t, *c))),
            )
    } else {
        div()
            .flex_none()
            .flex()
            .gap(px(3.))
            .children(bays_lit.iter().map(|c| bay(t, *c)))
    };

    let mut plate = div()
        .relative()
        .h(px(h))
        .px(px(8.))
        .flex()
        .items_center()
        .gap(px(8.))
        .rounded(px(5.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(t.steel_hi, 0.),
            linear_color_stop(t.steel_lo, 1.),
        ))
        .border_1()
        .border_color(hsla(0., 0., 1., 0.08))
        .shadow(vec![drop(0., 2., 1.), drop(12., 6., 0.8)]);

    if pulled {
        plate = plate
            .ml(px(-22.))
            .mr(px(-14.))
            .border_color(status.opacity(0.6))
            .bg(linear_gradient(
                180.,
                linear_color_stop(status.opacity(0.16), 0.),
                linear_color_stop(t.steel_lo, 1.),
            ))
            .shadow(vec![glow(status.opacity(0.55), 40.), drop(30., 18., 0.95)]);
    } else {
        plate = plate.mx(px(-6.));
    }

    plate
        .child(handle(t, h))
        .child(thumbscrew(t))
        .child(
            div()
                .flex_none()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(6.))
                .child(led(status, 7.))
                .child(
                    div()
                        .size(px(12.))
                        .rounded_full()
                        .bg(t.steel)
                        .border_1()
                        .border_color(hsla(0., 0., 1., 0.1)),
                ),
        )
        .child(
            div()
                .flex_none()
                .w(px(120.))
                .px(px(8.))
                .py(px(4.))
                .rounded(px(4.))
                .bg(hsla(0., 0., 0., 0.45))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        // Engraved plate: always light text on dark steel, in both themes.
                        .text_color(rgb(0xE7ECEC))
                        .truncate()
                        .child(u.server.name.clone()),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(8.5))
                        .text_color(rgb(0x5F6A70))
                        .child(u.server.label.clone().unwrap_or_default()),
                ),
        )
        .child(bays)
        .child(vent(t, if u.height_u > 1 { 11 } else { 4 }))
        .child(
            div()
                .flex_none()
                .w(px(84.))
                .flex()
                .flex_col()
                .gap(px(5.))
                .child(meter(t, "DSK", u.facts.disk_used_pct))
                .child(meter(t, "RAM", u.facts.mem_used_pct)),
        )
        .child(lcd(t, u))
        .child(nics(t, u))
        .child(thumbscrew(t))
        .child(handle(t, h))
}

/// A rail segment for one row, with punched holes and an engraved U number.
pub fn rail(t: &Theme, h: f32, label: Option<String>) -> Div {
    let holes = (h / 13.).floor() as usize;
    div()
        .relative()
        .flex_none()
        .w(px(30.))
        .h(px(h))
        .bg(linear_gradient(
            90.,
            linear_color_stop(t.steel_hi, 0.),
            linear_color_stop(t.steel, 1.),
        ))
        .flex()
        .flex_col()
        .items_center()
        .gap(px(6.))
        .pt(px(3.))
        .children((0..holes).map(|_| div().w(px(8.)).h(px(7.)).bg(t.hole)))
        .when_some(label, |d, l| {
            d.child(
                div()
                    .absolute()
                    .top(px(2.))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .px(px(2.))
                            .bg(t.steel)
                            .font_family(MONO)
                            .text_size(px(7.5))
                            .text_color(rgb(0x7B868B))
                            .child(l),
                    ),
            )
        })
}

pub fn blank_panel(t: &Theme, text: &'static str) -> Div {
    div()
        .mx(px(-6.))
        .h(px(30.))
        .rounded(px(5.))
        .bg(t.steel)
        .border_1()
        .border_color(hsla(0., 0., 1., 0.05))
        .flex()
        .items_center()
        .justify_center()
        .font_family(MONO)
        .text_size(px(9.))
        .text_color(rgb(0x4A5358))
        .child(text)
}
