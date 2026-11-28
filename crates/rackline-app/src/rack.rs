//! The rack: a 10U server cabinet where every server is a faceplate.
//!
//! Built to the Doop design "03 · All servers (home)", part by part: a cap
//! with perforated grilles, a key lock and status LEDs; steel rails with
//! square holes and U numbers on both sides; faceplates with knurled
//! thumbscrews on the ears, pull handles, a power ring and a blue locate LED,
//! a name plate, hot-swap drive sleds, a vent, segmented CPU/DSK/RAM meters,
//! an LCD with the score and the worst findings, RJ45 ports (red when open to
//! the internet) and a USB port; an open slot, blanking panels, and a power
//! strip with the fleet totals along the bottom.
//!
//! Hardware is dark steel at night and brushed light aluminium in Daylight:
//! [`hw`] maps the steel greys, while LCDs and LEDs stay as they are.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::Severity;

use crate::fleet::{Scan, Unit};
use crate::theme::{Theme, MONO};

/// Vertical pitch of one rack unit, and the height of a 1U faceplate.
pub const U_PITCH: f32 = 50.0;
pub const U_FACE: f32 = 48.0;
/// The rack is 10U tall, like the design.
pub const RACK_U: u32 = 10;
pub const CAB_W: f32 = 812.0;
const RAIL_W: f32 = 28.0;
/// Faceplates reach this far over each rail, so the ears sit on the rails.
const OVERHANG: f32 = 15.0;

const GREEN: u32 = 0x3DD68C;
const AMBER: u32 = 0xFFB224;
const RED: u32 = 0xFF6369;
const BLUE: u32 = 0x6CC4FF;

pub fn sev_color(t: &Theme, s: Severity) -> Hsla {
    match s {
        Severity::Critical => t.danger,
        Severity::Warning => t.warn,
        Severity::Info => t.ok,
    }
}

/// Hardware LEDs use fixed colours, the same in both themes.
fn sev_led(s: Severity) -> Hsla {
    match s {
        Severity::Critical => rgb(RED).into(),
        Severity::Warning => rgb(AMBER).into(),
        Severity::Info => rgb(GREEN).into(),
    }
}

fn pct_led(v: u8) -> Hsla {
    if v >= 85 {
        rgb(RED).into()
    } else if v >= 70 {
        rgb(AMBER).into()
    } else {
        rgb(GREEN).into()
    }
}

pub(crate) fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

static LIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Draw the hardware for Daylight (`true`) or Night shift. Set once per frame.
pub fn set_daylight(on: bool) {
    LIGHT.store(on, std::sync::atomic::Ordering::Relaxed);
}

fn daylight() -> bool {
    LIGHT.load(std::sync::atomic::Ordering::Relaxed)
}

/// A hardware colour. In Daylight the steel greys turn into light aluminium
/// and the light engravings turn dark; coloured parts (LCD glass, LEDs, ports)
/// keep their colour, like real hardware in a bright room.
pub(crate) fn hw(hex: u32) -> Hsla {
    let mut h: Hsla = rgb(hex).into();
    if daylight() && h.s < 0.3 {
        h.l = if h.l < 0.5 {
            0.95 - h.l * 0.7
        } else {
            0.16 + (1. - h.l) * 0.5
        };
        h.s *= 0.5;
    }
    h
}

/// A black shadow, softer in Daylight so recesses don't look dirty.
pub(crate) fn shade(a: f32) -> Hsla {
    hsla(0., 0., 0., if daylight() { a * 0.3 } else { a })
}

pub(crate) fn glow(color: Hsla, blur: f32) -> BoxShadow {
    BoxShadow {
        color,
        offset: point(px(0.), px(0.)),
        blur_radius: px(blur),
        spread_radius: px(0.),
        inset: false,
    }
}

pub(crate) fn shadow(color: Hsla, y: f32, blur: f32, spread: f32, inset: bool) -> BoxShadow {
    BoxShadow {
        color,
        offset: point(px(0.), px(y)),
        blur_radius: px(blur),
        spread_radius: px(spread),
        inset,
    }
}

/// Top highlight and bottom shade, the bevel every metal part has.
fn bevel(top: f32) -> Vec<BoxShadow> {
    vec![
        shadow(hsla(0., 0., 1., top), 1., 0., 0., true),
        shadow(shade(0.7), -1., 0., 0., true),
    ]
}

/// A recessed part: dark inner shadow and a faint lip below.
pub(crate) fn recess() -> Vec<BoxShadow> {
    vec![
        shadow(shade(1.), 1., 2., 0., true),
        shadow(hsla(0., 0., 1., 0.05), 1., 0., 0., false),
    ]
}

pub fn led(color: Hsla, size: f32) -> Div {
    div()
        .size(px(size))
        .rounded_full()
        .bg(color)
        .shadow(vec![glow(color, 8.)])
}

fn dot(color: Hsla, w: f32, h: f32, lit: bool) -> Div {
    div()
        .flex_none()
        .w(px(w))
        .h(px(h))
        .rounded(px(w.min(h) / 2.))
        .bg(color)
        .when(lit, |d| d.shadow(vec![glow(color, 4.)]))
}

// ---------------------------------------------------------------- patterns

fn rect(b: &Bounds<Pixels>, x: f32, y: f32, w: f32, h: f32) -> Bounds<Pixels> {
    Bounds::new(
        point(b.origin.x + px(x), b.origin.y + px(y)),
        size(px(w), px(h)),
    )
}

/// Round holes on an offset lattice: perforated steel.
pub(crate) fn mesh(cell_w: f32, cell_h: f32, r: f32, hole: Hsla, base: Hsla) -> Canvas<()> {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            w.paint_quad(fill(b, base).corner_radii(px(3.)));
            let (bw, bh) = (f32::from(b.size.width), f32::from(b.size.height));
            let mut row = 0;
            let mut y = cell_h / 2. - r;
            while y + 2. * r <= bh - 1. {
                let shift = if row % 2 == 1 { cell_w / 2. } else { 0. };
                let mut x = cell_w / 2. - r + shift;
                while x + 2. * r <= bw - 1. {
                    w.paint_quad(fill(rect(&b, x, y, 2. * r, 2. * r), hole).corner_radii(px(r)));
                    x += cell_w;
                }
                y += cell_h / 2.;
                row += 1;
            }
        },
    )
}

/// Parallel stripes. `vertical` stripes run top to bottom.
pub(crate) fn stripes(
    period: f32,
    line: f32,
    color: Hsla,
    base: Option<Hsla>,
    vertical: bool,
) -> Canvas<()> {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            if let Some(base) = base {
                w.paint_quad(fill(b, base));
            }
            let (bw, bh) = (f32::from(b.size.width), f32::from(b.size.height));
            let mut p = 0.;
            if vertical {
                while p < bw {
                    w.paint_quad(fill(rect(&b, p, 0., line.min(bw - p), bh), color));
                    p += period;
                }
            } else {
                while p < bh {
                    w.paint_quad(fill(rect(&b, 0., p, bw, line.min(bh - p)), color));
                    p += period;
                }
            }
        },
    )
}

/// A knurled thumbscrew with a cross head, as on real rack ears.
fn thumbscrew() -> Div {
    div().flex_none().size(px(13.)).child(
        canvas(
            |_, _, _| (),
            |b, _, w, _| {
                let r = 6.5;
                let cx = b.origin.x + px(r);
                let cy = b.origin.y + px(r);
                w.paint_quad(fill(b, hw(0x0B0C0D)).corner_radii(px(r)));
                w.paint_quad(fill(rect(&b, 0.5, 0.5, 12., 12.), hw(0x2C3134)).corner_radii(px(6.)));
                // Knurling: 20 light teeth around the rim.
                for i in 0..20 {
                    let a0 = (i as f32) * std::f32::consts::TAU / 20.;
                    let a1 = a0 + std::f32::consts::TAU / 40.;
                    let mut pb = PathBuilder::fill();
                    pb.move_to(point(cx, cy));
                    pb.line_to(point(cx + px(6. * a0.cos()), cy + px(6. * a0.sin())));
                    pb.line_to(point(cx + px(6. * a1.cos()), cy + px(6. * a1.sin())));
                    pb.close();
                    if let Ok(p) = pb.build() {
                        w.paint_path(p, hw(0x7A8387));
                    }
                }
                // Domed head.
                w.paint_quad(
                    fill(
                        rect(&b, 2.5, 2.5, 8., 8.),
                        linear_gradient(
                            160.,
                            linear_color_stop(hw(0xD0D6D8), 0.),
                            linear_color_stop(hw(0x3E4549), 1.),
                        ),
                    )
                    .corner_radii(px(4.)),
                );
                // Cross slot.
                for (dx, dy) in [(1.0f32, 1.0f32), (1.0, -1.0)] {
                    let h = 3.6;
                    let t = 0.55;
                    let mut pb = PathBuilder::fill();
                    pb.add_polygon(
                        &[
                            point(cx + px(-h * dx - t * dy), cy + px(-h * dy + t * dx)),
                            point(cx + px(h * dx - t * dy), cy + px(h * dy + t * dx)),
                            point(cx + px(h * dx + t * dy), cy + px(h * dy - t * dx)),
                            point(cx + px(-h * dx + t * dy), cy + px(-h * dy - t * dx)),
                        ],
                        true,
                    );
                    if let Ok(p) = pb.build() {
                        w.paint_path(p, hw(0x101213));
                    }
                }
            },
        )
        .size_full(),
    )
}

// ---------------------------------------------------------------- faceplate parts

fn ear(left: bool) -> Div {
    let d = div()
        .flex_none()
        .w(px(22.))
        .h_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(linear_gradient(
            if left { 90. } else { 270. },
            linear_color_stop(hw(0x33393D), 0.),
            linear_color_stop(hw(0x1C2023), 1.),
        ))
        .child(thumbscrew());
    if left {
        d.rounded_l(px(3.)).border_r_1().border_color(hw(0x050606))
    } else {
        d.rounded_r(px(3.)).border_l_1().border_color(hw(0x050606))
    }
}

fn handle(tall: bool) -> Div {
    let cap = || {
        div()
            .absolute()
            .left(px(-2.))
            .right(px(-2.))
            .h(px(5.))
            .rounded(px(2.))
            .bg(linear_gradient(
                180.,
                linear_color_stop(hw(0x3B4146), 0.),
                linear_color_stop(hw(0x1D2023), 1.),
            ))
            .border_1()
            .border_color(hw(0x08090A))
    };
    div()
        .relative()
        .flex_none()
        .w(px(9.))
        .h(relative(if tall { 0.72 } else { 0.62 }))
        .rounded(px(4.))
        .bg(linear_gradient(
            90.,
            linear_color_stop(hw(0x4A5156), 0.),
            linear_color_stop(hw(0x1B1E21), 1.),
        ))
        .border_1()
        .border_color(hw(0x08090A))
        .shadow(vec![
            shadow(hsla(0., 0., 1., 0.25), 1., 0., 0., true),
            shadow(shade(1.), 2., 3., 0., false),
        ])
        .child(cap().top(px(-3.)))
        .child(cap().bottom(px(-3.)))
}

/// Power ring (health) and the blue locate LED (selected box).
fn controls(health: Hsla, locate: bool) -> Div {
    div()
        .flex_none()
        .w(px(16.))
        .flex()
        .flex_col()
        .items_center()
        .gap(px(6.))
        .child(
            div()
                .relative()
                .size(px(14.))
                .rounded_full()
                .bg(linear_gradient(
                    160.,
                    linear_color_stop(hw(0x2B3134), 0.),
                    linear_color_stop(hw(0x0D0F10), 0.7),
                ))
                .border(px(1.5))
                .border_color(health)
                .shadow(vec![glow(health.opacity(0.9), 8.)])
                .child(
                    div()
                        .absolute()
                        .top(px(1.5))
                        .left(px(4.8))
                        .w(px(1.4))
                        .h(px(4.))
                        .rounded(px(1.))
                        .bg(hw(0x7E888C)),
                ),
        )
        .child(div().size(px(8.)).rounded(px(2.)).map(|d| {
            if locate {
                d.bg(hw(BLUE))
                    .border_1()
                    .border_color(hsla(0., 0., 1., 0.5))
                    .shadow(vec![glow(hw(BLUE), 8.)])
            } else {
                d.bg(hw(0x11181D))
                    .border_1()
                    .border_color(hw(BLUE).opacity(0.25))
            }
        }))
}

fn plate(u: &Unit) -> Div {
    let two = u.height_u > 1;
    let provider = u
        .server
        .label
        .clone()
        .unwrap_or_else(|| u.server.host.clone())
        .to_uppercase();
    div()
        .flex_none()
        .w(px(124.))
        .px(px(7.))
        .py(px(4.))
        .rounded(px(3.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(hw(0x0C0E0F), 0.),
            linear_color_stop(hw(0x121517), 1.),
        ))
        .shadow(recess())
        .when(two, |d| d.self_start().mt(px(12.)))
        .child(
            div()
                .text_size(px(12.))
                .line_height(px(15.))
                .font_weight(FontWeight::SEMIBOLD)
                // Engraved plate: light text on dark steel in both themes.
                .text_color(hw(0xE7ECEC))
                .truncate()
                .child(u.server.name.clone()),
        )
        .child(
            div()
                .font_family(MONO)
                .text_size(px(8.))
                .line_height(px(11.))
                .text_color(hw(0x6B767B))
                .truncate()
                .child(provider),
        )
        .when(two, |d| {
            d.child(
                div()
                    .mt(px(6.))
                    .pt(px(5.))
                    .border_t_1()
                    .border_dashed()
                    .border_color(hsla(0., 0., 1., 0.08))
                    .font_family(MONO)
                    .text_size(px(7.5))
                    .text_color(hw(0x5C676C))
                    .child(u.model.clone().unwrap_or_default().to_uppercase()),
            )
        })
}

/// One hot-swap drive sled, or a blank when `leds` is `None`.
fn sled(leds: Option<(Hsla, Option<Hsla>)>) -> Div {
    let base = div()
        .flex_none()
        .w(px(15.))
        .rounded(px(2.))
        .border_1()
        .border_color(hw(0x070808));
    match leds {
        None => base
            .h_full()
            .overflow_hidden()
            .child(stripes(4., 2., hw(0x141719), Some(hw(0x101214)), false).size_full()),
        Some((activity, fault)) => base
            .h_full()
            .bg(linear_gradient(
                180.,
                linear_color_stop(hw(0x2F3539), 0.),
                linear_color_stop(hw(0x1B1F22), 1.),
            ))
            .shadow(vec![shadow(hsla(0., 0., 1., 0.12), 1., 0., 0., true)])
            .flex()
            .flex_col()
            .items_center()
            .pt(px(2.))
            .pb(px(3.))
            .gap(px(2.))
            .child(
                div()
                    .flex_none()
                    .w(px(9.))
                    .h(px(5.))
                    .rounded(px(1.5))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(hw(0x59626A), 0.),
                        linear_color_stop(hw(0x363C41), 1.),
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .w(px(9.))
                    .rounded(px(1.))
                    .overflow_hidden()
                    .child(stripes(3., 1.5, hw(0x060707), Some(hw(0x24292C)), false).size_full()),
            )
            .child(
                div()
                    .flex()
                    .gap(px(2.))
                    .child(dot(activity, 3., 3., activity != hw(0x1F3A2C)))
                    .child(match fault {
                        Some(f) => dot(f, 3., 3., true),
                        None => dot(hw(0x2A2F33), 3., 3., false),
                    }),
            ),
    }
}

fn sleds(u: &Unit) -> Div {
    let two = u.height_u > 1;
    let slots = if two { 12 } else { 4 };
    let fault = if !u.facts.failed_units.is_empty() {
        Some(hw(RED))
    } else if u.facts.disk_used_pct.unwrap_or(0) >= 70 {
        Some(hw(AMBER))
    } else {
        None
    };
    let lit = u.drives.min(slots) as usize;
    let all: Vec<Div> = (0..slots as usize)
        .map(|i| {
            if i >= lit {
                sled(None)
            } else {
                // The first sleds blink green; idle ones in a big array glow dim.
                let act = if !two || i < 6 {
                    hw(GREEN)
                } else {
                    hw(0x1F3A2C)
                };
                sled(Some((act, if i == 0 { fault } else { None })))
            }
        })
        .collect();
    if two {
        let mut rows = all.into_iter();
        let top: Vec<Div> = rows.by_ref().take(6).collect();
        let bottom: Vec<Div> = rows.collect();
        div()
            .flex_none()
            .h_full()
            .py(px(5.))
            .flex()
            .flex_col()
            .gap(px(3.))
            .child(div().flex_1().flex().gap(px(2.)).children(top))
            .child(div().flex_1().flex().gap(px(2.)).children(bottom))
    } else {
        div()
            .flex_none()
            .h_full()
            .py(px(3.))
            .flex()
            .gap(px(2.))
            .children(all)
    }
}

fn vent(u: &Unit) -> Div {
    let m = if u.height_u > 1 { 10. } else { 8. };
    div().flex_1().min_w(px(24.)).h_full().py(px(m)).child(
        div()
            .size_full()
            .rounded(px(3.))
            .overflow_hidden()
            .shadow(recess())
            .map(|d| {
                if u.slot_vent {
                    d.bg(hw(0x22272A))
                        .py(px(4.))
                        .child(stripes(5., 2., hw(0x030404), None, true).size_full())
                } else {
                    d.child(mesh(6., 5.2, 1.5, hw(0x030404), hw(0x22272A)).size_full())
                }
            }),
    )
}

fn meter(label: &'static str, v: Option<u8>) -> Div {
    let v = v.unwrap_or(0);
    let col = pct_led(v);
    let lit = ((v as f32) / 10.).round() as usize;
    div()
        .h(px(9.))
        .flex()
        .items_center()
        .gap(px(5.))
        .child(div().w(px(17.)).child(label))
        .child(
            div()
                .flex()
                .gap(px(1.5))
                .p(px(1.5))
                .rounded(px(2.))
                .bg(hw(0x060707))
                .children((0..10).map(|i| {
                    if i < lit {
                        dot(col, 5., 5., true).rounded(px(0.5))
                    } else {
                        dot(hw(0x171B1D), 5., 5., false).rounded(px(0.5))
                    }
                })),
        )
        .child(
            div()
                .w(px(14.))
                .flex()
                .justify_end()
                .text_size(px(8.))
                .text_color(if v >= 70 { col } else { hw(0x89959A) })
                .child(v.to_string()),
        )
}

fn meters(u: &Unit) -> Div {
    div()
        .flex_none()
        .flex()
        .flex_col()
        .gap(px(3.))
        .font_family(MONO)
        .text_size(px(7.))
        .text_color(hw(0x5F6A70))
        .child(meter("CPU", u.cpu_pct))
        .child(meter("DSK", u.facts.disk_used_pct))
        .child(meter("RAM", u.facts.mem_used_pct))
}

/// Squeeze an error into the LCD's upper-case characters.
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

fn lcd(u: &Unit) -> Div {
    let status = u.status();
    let col = sev_led(status);
    let (top, bottom) = match status {
        Severity::Critical => (0x1A0607, 0x250A0C),
        Severity::Warning => (0x160F04, 0x1F1606),
        Severity::Info => (0x06130C, 0x0A1C12),
    };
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
        .relative()
        .flex_none()
        .w(px(166.))
        .h(px(36.))
        .px(px(9.))
        .rounded(px(3.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(hw(top), 0.),
            linear_color_stop(hw(bottom), 1.),
        ))
        .border_2()
        .border_color(hw(0x08090A))
        .shadow(vec![
            shadow(hsla(0., 0., 1., 0.07), 0., 0., 1., false),
            shadow(shade(0.85), 2., 6., 0., true),
            glow(col.opacity(0.12), 14.),
        ])
        .flex()
        .items_center()
        .gap(px(9.))
        .font_family(MONO)
        .text_color(col)
        .child(
            div()
                .text_size(px(20.))
                .line_height(px(20.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(score),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .min_w_0()
                .text_size(px(8.))
                .line_height(px(11.))
                .overflow_hidden()
                .child(div().whitespace_nowrap().child(l1))
                .child(div().whitespace_nowrap().opacity(0.62).child(l2)),
        )
        // Scanlines and a glass sheen over the segments.
        .child(
            div()
                .absolute()
                .inset_0()
                .child(stripes(2., 1., shade(0.28), None, false).size_full()),
        )
}

/// One RJ45 port: link and activity LEDs, the metal jack, the port label.
fn rj45(label: String, bad: bool, active: bool) -> Div {
    let link = if bad { hw(RED) } else { hw(GREEN) };
    let act = if active { hw(AMBER) } else { hw(0x2A2F33) };
    let (hi, lo) = if bad {
        (0xFF9A9E, 0xA3383D)
    } else {
        (0x9AA3A7, 0x596266)
    };
    div()
        .flex_none()
        .w(px(20.))
        .flex()
        .flex_col()
        .items_center()
        .gap(px(1.5))
        .child(
            div()
                .w(px(16.))
                .flex()
                .justify_between()
                .child(dot(link, 3., 2.5, true).rounded(px(0.5)))
                .child(dot(act, 3., 2.5, active).rounded(px(0.5))),
        )
        .child(
            div()
                .relative()
                .w(px(18.))
                .h(px(13.))
                .rounded(px(1.5))
                .bg(linear_gradient(
                    180.,
                    linear_color_stop(hw(hi), 0.),
                    linear_color_stop(hw(lo), 1.),
                ))
                .when(bad, |d| d.shadow(vec![glow(hw(RED).opacity(0.6), 6.)]))
                // The socket: a wide mouth with the clip notch below it.
                .child(
                    div()
                        .absolute()
                        .top(px(1.5))
                        .left(px(1.5))
                        .right(px(1.5))
                        .h(px(6.2))
                        .bg(hw(0x050606)),
                )
                .child(
                    div()
                        .absolute()
                        .top(px(7.5))
                        .left(px(5.))
                        .right(px(5.))
                        .bottom(px(1.5))
                        .bg(hw(0x0B0D0E)),
                ),
        )
        .child(
            div()
                .font_family(MONO)
                .text_size(px(6.5))
                .line_height(px(8.))
                .text_color(if bad { hw(0xFF9A9E) } else { hw(0x7B868B) })
                .child(label),
        )
}

fn nics(u: &Unit) -> Div {
    let two = u.height_u > 1;
    let mut ports: Vec<Div> = u
        .facts
        .open_ports
        .iter()
        .take(4)
        .enumerate()
        .map(|(i, p)| {
            let bad = p.public && ![22, 80, 443].contains(&p.port);
            rj45(p.port.to_string(), bad, p.public || i == 0)
        })
        .collect();
    if two {
        // A 2U box has its second NIC and the management port too.
        for (k, name) in ["eth1", "ipmi"].iter().enumerate() {
            if ports.len() < 4 {
                ports.push(rj45((*name).into(), false, k == 0));
            }
        }
        div()
            .flex_none()
            .w(px(43.))
            .flex()
            .flex_wrap()
            .gap_x(px(3.))
            .gap_y(px(6.))
            .children(ports)
    } else {
        div()
            .flex_none()
            .w(px(89.))
            .flex()
            .gap(px(3.))
            .children(ports)
    }
}

fn usb() -> Div {
    div()
        .relative()
        .flex_none()
        .w(px(6.))
        .h(px(13.))
        .rounded(px(1.))
        .bg(hw(0x050606))
        .border_1()
        .border_color(hw(0x6B7478))
        .child(
            div()
                .absolute()
                .left(px(0.5))
                .top(px(1.))
                .bottom(px(1.))
                .w(px(1.5))
                .bg(hw(0x3C7FC0)),
        )
}

/// The steel face shared by servers and blanking panels.
fn face(pulled: Option<Hsla>, panel: bool) -> Div {
    let (a, b) = if panel {
        (0x1D2124, 0x0F1112)
    } else {
        (0x202427, 0x111315)
    };
    let d = div()
        .relative()
        .size_full()
        .flex()
        .items_center()
        .gap(px(7.))
        .rounded(px(3.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(hw(a), 0.),
            linear_color_stop(hw(b), 1.),
        ))
        .border_1();
    match pulled {
        Some(col) => d.border_color(col.opacity(0.6)).shadow({
            let mut s = bevel(0.2);
            s.push(shadow(col.opacity(0.22), 0., 0., 1., false));
            s.push(shadow(col.opacity(0.55), 0., 34., -6., false));
            s.push(shadow(shade(0.75), 9., 7., 0., false));
            s
        }),
        None => d.border_color(hsla(0., 0., 1., 0.075)).shadow({
            let mut s = bevel(0.16);
            s.push(shadow(shade(1.), 1., 0., 0., false));
            s.push(shadow(shade(1.), 4., 8., -4., false));
            s
        }),
    }
}

/// The top of the chassis, visible when a server is pulled out.
fn lid() -> Div {
    div()
        .absolute()
        .top(px(-7.))
        .left(relative(0.035))
        .right(relative(0.035))
        .h(px(8.))
        .child(
            canvas(
                |_, _, _| (),
                |b, _, w, _| {
                    let (bw, bh) = (f32::from(b.size.width), f32::from(b.size.height));
                    let o = b.origin;
                    let mut pb = PathBuilder::fill();
                    pb.add_polygon(
                        &[
                            point(o.x + px(bw * 0.02), o.y),
                            point(o.x + px(bw * 0.98), o.y),
                            point(o.x + px(bw), o.y + px(bh)),
                            point(o.x, o.y + px(bh)),
                        ],
                        true,
                    );
                    if let Ok(p) = pb.build() {
                        w.paint_path(p, hw(0x343A3E));
                    }
                    let mut x = bw * 0.02 + 6.;
                    while x < bw * 0.98 {
                        w.paint_quad(fill(rect(&b, x, 0., 1., bh), shade(0.35)));
                        x += 7.;
                    }
                },
            )
            .size_full(),
        )
}

/// One server faceplate. `pulled` slides it out of the rack and lights its edge.
pub fn faceplate(u: &Unit, pulled: bool) -> Div {
    let two = u.height_u > 1;
    let health = sev_led(u.status());
    let mut fc = face(pulled.then_some(health), false)
        .child(ear(true))
        .child(handle(two))
        .child(controls(health, pulled))
        .child(plate(u))
        .child(sleds(u))
        .child(vent(u));
    fc = if two {
        fc.child(
            div()
                .flex_none()
                .w(px(166.))
                .flex()
                .flex_col()
                .gap(px(9.))
                .child(lcd(u))
                .child(div().px(px(4.)).child(meters(u))),
        )
    } else {
        fc.child(div().w(px(112.)).flex_none().child(meters(u)))
            .child(lcd(u))
    };
    let fc = fc
        .child(nics(u))
        .child(usb())
        .child(handle(two))
        .child(ear(false));
    div()
        .relative()
        .size_full()
        .when(pulled, |d| d.child(lid()))
        .child(fc)
}

/// Where a unit sits in the bay: absolutely placed, reaching over the rails.
/// `top_u` counts from the top of the rack (0 is the highest slot).
pub fn slot(top_u: u32, height_u: u32, pulled: bool) -> Div {
    let top = 1. + U_PITCH * top_u as f32;
    let h = U_FACE + U_PITCH * (height_u as f32 - 1.);
    let grow = if pulled { 13. } else { 0. };
    div()
        .absolute()
        .top(px(top - if pulled { 1.5 } else { 0. }))
        .h(px(h + if pulled { 1.5 } else { 0. }))
        .left(px(-OVERHANG - grow))
        .right(px(-OVERHANG - grow))
}

/// An empty slot, inviting you to rack a server.
pub fn open_slot(top_u: u32, u_number: u32) -> Div {
    let amber = hw(0xFFC24D);
    div()
        .absolute()
        .top(px(1. + U_PITCH * top_u as f32))
        .h(px(U_FACE))
        .left(px(4.))
        .right(px(4.))
        .rounded(px(3.))
        .border_1()
        .border_dashed()
        .border_color(hw(AMBER).opacity(0.28))
        .bg(linear_gradient(
            180.,
            linear_color_stop(shade(0.), 0.),
            linear_color_stop(hw(AMBER).opacity(0.06), 1.),
        ))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .font_family(MONO)
        .text_size(px(9.))
        .text_color(hw(0x6B767B))
        .child(
            div()
                .relative()
                .size(px(14.))
                .rounded(px(3.))
                .border_1()
                .border_color(hw(AMBER).opacity(0.35))
                .child(
                    div()
                        .absolute()
                        .top(px(5.5))
                        .left(px(3.))
                        .w(px(7.))
                        .h(px(1.))
                        .bg(amber),
                )
                .child(
                    div()
                        .absolute()
                        .top(px(2.5))
                        .left(px(6.))
                        .w(px(1.))
                        .h(px(7.))
                        .bg(amber),
                ),
        )
        .child(
            div()
                .flex()
                .child(format!("U{u_number} · OPEN SLOT · "))
                .child(div().text_color(amber).child("⌘N"))
                .child(" TO RACK A SERVER"),
        )
}

/// A blanking panel: perforated (`brush` false) or a cable brush strip.
pub fn blank(top_u: u32, brush: bool) -> Div {
    let inner = if brush {
        div()
            .flex_1()
            .h(px(16.))
            .mx(px(30.))
            .rounded(px(8.))
            .bg(hw(0x020203))
            .overflow_hidden()
            .shadow(vec![
                shadow(shade(1.), 2., 3., 0., true),
                shadow(hsla(0., 0., 1., 0.07), 1., 0., 0., false),
            ])
            .flex()
            .flex_col()
            .child(
                div()
                    .h(relative(0.41))
                    .child(stripes(2.5, 1., hw(0x464E54).opacity(0.55), None, true).size_full()),
            )
            .child(div().flex_1())
            .child(
                div()
                    .h(relative(0.41))
                    .child(stripes(2.5, 1., hw(0x464E54).opacity(0.55), None, true).size_full()),
            )
    } else {
        div().flex_1().h_full().py(px(8.)).child(
            div()
                .size_full()
                .rounded(px(2.))
                .overflow_hidden()
                .shadow(recess())
                .child(mesh(5., 4.4, 1.3, hw(0x030404), hw(0x1B1F22)).size_full()),
        )
    };
    slot(top_u, 1, false).child(
        face(None, true)
            .child(ear(true))
            .child(inner)
            .child(ear(false)),
    )
}

/// The rack rail on one side: square holes, three per U, and U numbers.
pub fn rail(right: bool, units: u32) -> Div {
    div()
        .relative()
        .flex_none()
        .w(px(RAIL_W))
        .h_full()
        .bg(linear_gradient(
            if right { 270. } else { 90. },
            linear_color_stop(hw(0x1C2023), 0.),
            linear_color_stop(hw(0x2A2F33), 1.),
        ))
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, w, _| {
                    let hole_x = if right { 6. } else { 16. };
                    let num_x = if right { 15. } else { 0. };
                    let bw = f32::from(b.size.width);
                    let bh = f32::from(b.size.height);
                    let (outer, inner) = if right { (bw - 1., 0.) } else { (0., bw - 1.) };
                    w.paint_quad(fill(rect(&b, outer, 0., 1., bh), hsla(0., 0., 1., 0.06)));
                    w.paint_quad(fill(rect(&b, inner, 0., 1., bh), hw(0x000000)));
                    for u in 0..units {
                        let y0 = U_PITCH * u as f32;
                        for hy in [4.1, 22., 39.9] {
                            w.paint_quad(
                                fill(rect(&b, hole_x, y0 + hy, 6., 6.), hw(0x030304))
                                    .corner_radii(px(0.7)),
                            );
                            w.paint_quad(fill(
                                rect(&b, hole_x, y0 + hy + 6., 6., 0.8),
                                hsla(0., 0., 1., 0.09),
                            ));
                        }
                        w.paint_quad(fill(rect(&b, num_x, y0, 13., 0.7), shade(0.55)));
                    }
                },
            )
            .absolute()
            .inset_0(),
        )
        .children((0..units).map(move |k| {
            div()
                .absolute()
                .top(px(U_PITCH * k as f32))
                .h(px(U_PITCH))
                .w(px(13.))
                .map(|d| if right { d.right_0() } else { d.left_0() })
                .flex()
                .items_center()
                .justify_center()
                .font_family(MONO)
                .text_size(px(7.5))
                .text_color(hw(0x7F8A8F))
                .child((units - k).to_string())
        }))
}

fn perf_strip() -> Div {
    div()
        .flex_none()
        .w(px(46.))
        .h(px(16.))
        .rounded(px(3.))
        .overflow_hidden()
        .shadow(recess())
        .child(mesh(5., 5., 1.2, hw(0x050606), hw(0x202427)).size_full())
}

/// The cabinet's top cap: grilles, the rack badge, a summary, the key lock
/// and the three status LEDs.
pub fn cap(meta: String) -> Div {
    div()
        .h(px(34.))
        .mb(px(6.))
        .px(px(10.))
        .rounded_t(px(7.))
        .rounded_b(px(4.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(hw(0x2A2F33), 0.),
            linear_color_stop(hw(0x141619), 1.),
        ))
        .border_1()
        .border_color(hsla(0., 0., 1., 0.07))
        .shadow(vec![
            shadow(hsla(0., 0., 1., 0.12), 1., 0., 0., true),
            shadow(shade(1.), 2., 0., 0., false),
        ])
        .flex()
        .items_center()
        .gap(px(10.))
        .child(perf_strip())
        .child(
            div()
                .px(px(8.))
                .py(px(3.))
                .rounded(px(3.))
                .bg(linear_gradient(
                    180.,
                    linear_color_stop(hw(0x0B0D0E), 0.),
                    linear_color_stop(hw(0x111416), 1.),
                ))
                .border_1()
                .border_color(hsla(0., 0., 1., 0.1))
                .shadow(recess())
                .font_family(MONO)
                .text_size(px(9.5))
                .text_color(hw(0xB4BDC1))
                .child("RACKLINE  ·  RACK 01"),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .font_family(MONO)
                .text_size(px(9.5))
                .text_color(hw(0x7B868B))
                .child(meta),
        )
        // Key lock.
        .child(
            div()
                .flex_none()
                .size(px(18.))
                .rounded_full()
                .bg(linear_gradient(
                    150.,
                    linear_color_stop(hw(0xC9D0D3), 0.),
                    linear_color_stop(hw(0x2B3033), 1.),
                ))
                .border_1()
                .border_color(shade(0.4))
                .shadow(vec![shadow(shade(1.), 1., 2., 0., false)])
                .flex()
                .items_center()
                .justify_center()
                .child(div().w(px(2.)).h(px(8.)).rounded(px(1.)).bg(hw(0x0B0C0D))),
        )
        .child(
            div()
                .flex_none()
                .flex()
                .gap(px(5.))
                .px(px(6.))
                .py(px(4.))
                .rounded(px(4.))
                .bg(hw(0x0A0B0C))
                .shadow(vec![shadow(shade(1.), 1., 2., 0., true)])
                .child(dot(hw(RED), 6., 6., true))
                .child(dot(hw(AMBER), 6., 6., true))
                .child(dot(hw(GREEN), 6., 6., true)),
        )
        .child(perf_strip())
}

/// The bay behind the faceplates, with a rail on each side. `slots` holds the
/// absolutely placed units, panels and open slots.
pub fn bay(slots: Vec<AnyElement>) -> Div {
    div()
        .relative()
        .h(px(U_PITCH * RACK_U as f32))
        .flex()
        .rounded(px(4.))
        .bg(hw(0x040505))
        .shadow(vec![
            shadow(shade(1.), 0., 0., 1., true),
            shadow(shade(1.), 10., 24., 0., true),
        ])
        .child(rail(false, RACK_U))
        .child(div().relative().flex_1().h_full().children(slots))
        .child(rail(true, RACK_U))
}

/// One reading on the power strip.
pub fn pdu_seg(n: usize, color: Hsla, label: &'static str) -> Div {
    div()
        .flex_none()
        .h(px(24.))
        .px(px(9.))
        .flex()
        .items_center()
        .gap(px(6.))
        .rounded(px(3.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(hw(0x07090A), 0.),
            linear_color_stop(hw(0x0C0F10), 1.),
        ))
        .shadow(vec![
            shadow(shade(1.), 1., 3., 0., true),
            shadow(hsla(0., 0., 1., 0.05), 1., 0., 0., false),
        ])
        .child(
            div()
                .font_family(MONO)
                .text_size(px(14.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(n.to_string()),
        )
        .child(
            div()
                .text_size(px(8.5))
                .text_color(hw(0x7B868B))
                .child(label),
        )
}

/// The power strip along the bottom: the fleet totals and four outlets.
pub fn pdu(plug: Svg, segs: Vec<Div>) -> Div {
    div()
        .h(px(40.))
        .mt(px(6.))
        .px(px(10.))
        .rounded_t(px(4.))
        .rounded_b(px(7.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(hw(0x24292C), 0.),
            linear_color_stop(hw(0x111315), 1.),
        ))
        .border_1()
        .border_color(hsla(0., 0., 1., 0.07))
        .shadow(vec![
            shadow(hsla(0., 0., 1., 0.1), 1., 0., 0., true),
            shadow(shade(1.), 1., 0., 0., false),
        ])
        .flex()
        .items_center()
        .gap(px(8.))
        .child(
            div()
                .flex_none()
                .size(px(24.))
                .rounded(px(5.))
                .bg(hw(0x0B0D0E))
                .shadow(vec![shadow(shade(1.), 1., 2., 0., true)])
                .flex()
                .items_center()
                .justify_center()
                .child(plug),
        )
        .child(
            div()
                .mr(px(4.))
                .font_family(MONO)
                .text_size(px(9.))
                .text_color(hw(0x7B868B))
                .child("FLEET"),
        )
        .children(segs)
        .child(div().flex_1())
        .child(div().flex().gap(px(4.)).children((0..4).map(|_| {
            div()
                .relative()
                .size(px(14.))
                .h(px(18.))
                .rounded(px(3.))
                .bg(hw(0x07090A))
                .shadow(vec![
                    shadow(shade(1.), 1., 2., 0., true),
                    shadow(hsla(0., 0., 1., 0.05), 1., 0., 0., false),
                ])
                .child(
                    div()
                        .absolute()
                        .top(px(5.))
                        .left(px(4.))
                        .w(px(2.))
                        .h(px(6.))
                        .rounded(px(1.))
                        .bg(hw(0x262B2E)),
                )
                .child(
                    div()
                        .absolute()
                        .top(px(5.))
                        .right(px(4.))
                        .w(px(2.))
                        .h(px(6.))
                        .rounded(px(1.))
                        .bg(hw(0x262B2E)),
                )
        })))
}

/// The cabinet frame around cap, bay and power strip, standing on two feet.
pub fn cabinet(cap: Div, bay: Div, pdu: Div) -> Div {
    let foot = || {
        div()
            .w(px(54.))
            .h(px(9.))
            .rounded_b(px(4.))
            .bg(linear_gradient(
                180.,
                linear_color_stop(hw(0x1B1E21), 0.),
                linear_color_stop(hw(0x0A0B0C), 1.),
            ))
            .shadow(vec![shadow(shade(1.), 4., 8., 0., false)])
    };
    div()
        .relative()
        .w(px(CAB_W))
        .flex_none()
        .pt(px(8.))
        .px(px(9.))
        .pb(px(10.))
        .rounded(px(12.))
        .bg(linear_gradient(
            90.,
            linear_color_stop(hw(0x1B1F22), 0.),
            linear_color_stop(hw(0x16191C), 1.),
        ))
        .border_1()
        .border_color(hsla(0., 0., 1., 0.08))
        .shadow(vec![
            shadow(hsla(0., 0., 1., 0.12), 1., 0., 0., true),
            shadow(shade(0.8), -1., 0., 0., true),
            shadow(shade(1.), 40., 70., -30., false),
            shadow(shade(1.), 0., 0., 1., false),
        ])
        .child(cap)
        .child(bay)
        .child(pdu)
        .child(
            div()
                .absolute()
                .left(px(30.))
                .right(px(30.))
                .bottom(px(-9.))
                .h(px(9.))
                .flex()
                .justify_between()
                .child(foot())
                .child(foot()),
        )
}
