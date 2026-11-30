//! The server screens' shared parts and the dashboard, built to the Doop
//! designs "04 · Server dashboard" and "05 · Terminal": the rack sidebar
//! with a 1U blade per server, the page header, the service board, gauge
//! rings, the diagnosis, the pulse chart and the live audit.

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::Severity;
use rackline_ssh::stats::{human_bytes, human_uptime};

use crate::field::FieldId;
use crate::fleet::{Scan, Unit};
use crate::live::{Link, Live, HISTORY};
use crate::rack::{c, glow, recess, sev_color, shadow, stripes, RACK_U};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline, Screen};

const GREEN: u32 = 0x3DD68C;
const AMBER: u32 = 0xFFB224;
const RED: u32 = 0xFF6369;

/// Amber and red for text: the glowing tints on dark, deeper on daylight.
pub fn amber_text(t: &Theme) -> Hsla {
    if t.mode == Mode::Dark {
        c(0xFFC24D)
    } else {
        c(0xB7791F)
    }
}

pub fn red_text(t: &Theme) -> Hsla {
    if t.mode == Mode::Dark {
        c(0xFF9A9E)
    } else {
        c(0xC8373C)
    }
}

/// Read-only commands one key away in the terminal (Alt+1..4). They are
/// typed, not run: you still press Enter.
pub const SNIPPETS: &[(&str, &str)] = &[
    ("disk free", "df -h"),
    ("biggest here", "du -sh * | sort -h | tail"),
    ("containers", "docker ps"),
    ("who is on", "who"),
];

fn led_hex(s: Severity) -> u32 {
    match s {
        Severity::Critical => RED,
        Severity::Warning => AMBER,
        Severity::Info => GREEN,
    }
}

/// A soft round glow behind content: a transparent dot with a huge shadow.
pub fn bloom(color: Hsla, size: f32) -> Div {
    div()
        .absolute()
        .size(px(size * 0.2))
        .rounded_full()
        .shadow(vec![BoxShadow {
            color,
            offset: point(px(0.), px(0.)),
            blur_radius: px(size * 0.5),
            spread_radius: px(size * 0.3),
            inset: false,
        }])
}

/// Glass panel: the design's `.glass`.
pub fn glass(t: &Theme) -> Div {
    let dark = t.mode == Mode::Dark;
    if !t.rack {
        // Clean: a flat panel with a hairline border and a soft lift.
        return div()
            .relative()
            .rounded(px(10.))
            .bg(t.panel)
            .border_1()
            .border_color(t.glass_line)
            .shadow(vec![shadow(
                hsla(0., 0., 0., if dark { 0.25 } else { 0.05 }),
                1.,
                2.,
                0.,
                false,
            )]);
    }
    div()
        .relative()
        .rounded(px(16.))
        .bg(if dark {
            linear_gradient(
                180.,
                linear_color_stop(hsla(0., 0., 1., 0.045), 0.),
                linear_color_stop(hsla(0., 0., 1., 0.012), 1.),
            )
        } else {
            linear_gradient(
                180.,
                linear_color_stop(hsla(0., 0., 1., 0.85), 0.),
                linear_color_stop(hsla(0., 0., 1., 0.65), 1.),
            )
        })
        .border_1()
        .border_color(t.glass_line)
        .shadow(vec![
            shadow(
                if dark {
                    hsla(0., 0., 1., 0.10)
                } else {
                    hsla(0., 0., 1., 0.95)
                },
                1.,
                0.,
                0.,
                true,
            ),
            shadow(
                hsla(0., 0., 0., if dark { 0.9 } else { 0.12 }),
                24.,
                48.,
                -24.,
                false,
            ),
        ])
}

pub fn eyebrow(t: &Theme, s: impl Into<SharedString>) -> Div {
    let s: SharedString = s.into();
    div()
        .text_size(px(if t.rack { 10. } else { 11.5 }))
        .font_weight(if t.rack {
            FontWeight::MEDIUM
        } else {
            FontWeight::SEMIBOLD
        })
        .text_color(t.muted)
        .child(crate::theme::caps(t, &s))
}

/// Button variants, one look across the app: solid fills, a 1 px border,
/// 7 px corners, and darker on hover and press. No gradients, no glow.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Btn {
    /// The one main action on a screen.
    Primary,
    /// Everything else that does something.
    Secondary,
    /// Low-emphasis actions inside cards and lists.
    Ghost,
    /// Actions that trust, remove or override something.
    Danger,
}

const PRIMARY: u32 = 0xF5A524;
const PRIMARY_HOVER: u32 = 0xFFB23F;
const PRIMARY_DOWN: u32 = 0xE0940F;
const PRIMARY_LINE: u32 = 0xC9820A;
const PRIMARY_INK: u32 = 0x1A1204;

/// A button in `t`'s colours. Add `.on_click` and, when it can't be used now,
/// [`disabled`].
pub fn btn(
    t: &Theme,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    v: Btn,
) -> Stateful<Div> {
    let dark = t.mode == Mode::Dark;
    let base = div()
        .id(id)
        .flex_none()
        .h(px(32.))
        .px(px(14.))
        .rounded(px(7.))
        .border_1()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .child(label.into());
    let tint = |a: f32| {
        if dark {
            hsla(0., 0., 1., a)
        } else {
            hsla(0., 0., 0., a)
        }
    };
    match v {
        Btn::Primary if !t.rack => base
            .bg(t.accent)
            .border_color(t.accent)
            .text_color(c(0xFFFFFF))
            .hover(move |d| d.opacity(0.92))
            .active(move |d| d.opacity(0.85)),
        Btn::Primary => base
            .bg(c(PRIMARY))
            .border_color(c(PRIMARY_LINE))
            .text_color(c(PRIMARY_INK))
            .font_weight(FontWeight::SEMIBOLD)
            .hover(|d| d.bg(c(PRIMARY_HOVER)))
            .active(|d| d.bg(c(PRIMARY_DOWN))),
        Btn::Secondary if !t.rack => base
            .bg(t.panel)
            .border_color(if dark { c(0x30353D) } else { c(0xD1D5DB) })
            .text_color(t.ink)
            .hover(move |d| d.bg(tint(0.05)))
            .active(move |d| d.bg(tint(0.09))),
        Btn::Secondary => base
            .bg(if dark { c(0x1A1D20) } else { c(0xFFFFFF) })
            .border_color(if dark { c(0x30353A) } else { c(0xD6D1C8) })
            .text_color(t.ink)
            .hover(move |d| d.bg(if dark { c(0x22262A) } else { c(0xF4F1EC) }))
            .active(move |d| d.bg(if dark { c(0x15181A) } else { c(0xEAE6DF) })),
        Btn::Ghost => base
            .border_color(hsla(0., 0., 0., 0.))
            .text_color(t.muted)
            .hover(move |d| d.bg(tint(0.06)).text_color(t.ink))
            .active(move |d| d.bg(tint(0.1))),
        Btn::Danger => base
            .bg(t.danger.opacity(if dark { 0.12 } else { 0.08 }))
            .border_color(t.danger.opacity(0.55))
            .text_color(t.danger)
            .hover(move |d| d.bg(t.danger.opacity(0.2)))
            .active(move |d| d.bg(t.danger.opacity(0.28))),
    }
}

/// Greyed out and inert.
pub fn disabled(d: Stateful<Div>) -> Stateful<Div> {
    d.opacity(0.45).cursor_default()
}

/// The keyboard shortcut chip inside a button.
pub fn kbd(keys: &'static str) -> Div {
    div()
        .px(px(5.))
        .py(px(1.))
        .rounded(px(4.))
        .bg(if crate::theme::rack_look() {
            rgba(0x1A12041F)
        } else {
            rgba(0xFFFFFF2E)
        })
        .font_family(MONO)
        .text_size(px(10.5))
        .font_weight(FontWeight::MEDIUM)
        .child(keys)
}

/// The primary action with its shortcut. Kept under its old name; it is a
/// solid [`Btn::Primary`] now.
pub fn glow_button(
    id: &'static str,
    label: impl Into<SharedString>,
    keys: &'static str,
) -> Stateful<Div> {
    let label: SharedString = label.into();
    let rack = crate::theme::rack_look();
    let accent = c(crate::theme::accent_hex());
    div()
        .id(id)
        .flex_none()
        .h(px(32.))
        .px(px(14.))
        .rounded(px(7.))
        .border_1()
        .map(|d| {
            if rack {
                d.border_color(c(PRIMARY_LINE))
                    .bg(c(PRIMARY))
                    .hover(|d| d.bg(c(PRIMARY_HOVER)))
                    .active(|d| d.bg(c(PRIMARY_DOWN)))
            } else {
                d.border_color(accent)
                    .bg(accent)
                    .hover(|d| d.opacity(0.92))
                    .active(|d| d.opacity(0.85))
            }
        })
        .flex()
        .items_center()
        .justify_center()
        .gap(px(10.))
        .text_size(px(12.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(if rack { c(PRIMARY_INK) } else { c(0xFFFFFF) })
        .cursor_pointer()
        .child(label)
        .when(!keys.is_empty(), |d| d.child(kbd(keys)))
}

/// Small rounded pill with an icon, as in the dashboard header.
pub fn chip(t: &Theme, ic: &'static str, ic_col: Hsla, text: String, text_col: Hsla) -> Div {
    div()
        .flex_none()
        .h(px(28.))
        .px(px(10.))
        .rounded_full()
        .bg(if t.mode == Mode::Dark {
            hsla(0., 0., 1., 0.035)
        } else {
            hsla(0., 0., 1., 0.72)
        })
        .border_1()
        .border_color(t.glass_line)
        .flex()
        .items_center()
        .gap(px(6.))
        .font_family(MONO)
        .text_size(px(11.))
        .text_color(text_col)
        .child(icon(ic, 12., ic_col))
        .child(text)
}

pub fn small_button(t: &Theme, id: &'static str, label: String, secondary: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .h(px(24.))
        .px(px(9.))
        .rounded(px(5.))
        .flex()
        .items_center()
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .map(|d| {
            if secondary {
                d.bg(if t.mode == Mode::Dark {
                    c(0x171B1E)
                } else {
                    c(0xFBFAF6)
                })
                .border_1()
                .border_color(if t.mode == Mode::Dark {
                    c(0x22282C)
                } else {
                    c(0xE7E2D8)
                })
                .text_color(t.ink)
            } else {
                d.text_color(t.muted).hover(|d| d.text_color(t.ink))
            }
        })
        .child(label)
}

/// Where a provider region code is, for the page eyebrow.
pub fn region_name(code: &str) -> String {
    let c = code.trim().to_uppercase();
    let city = match c.trim_end_matches(char::is_numeric) {
        "FRA" => "Frankfurt",
        "NYC" => "New York",
        "AMS" => "Amsterdam",
        "HEL" => "Helsinki",
        "FSN" => "Falkenstein",
        "NBG" => "Nuremberg",
        "LON" => "London",
        "SFO" => "San Francisco",
        "SGP" => "Singapore",
        "TOR" => "Toronto",
        "BLR" => "Bangalore",
        "SYD" => "Sydney",
        "ASH" => "Ashburn",
        "HIL" => "Hillsboro",
        _ => return code.trim().to_string(),
    };
    city.to_string()
}

/// Which group a server sits in on the sidebar.
pub fn group_of(u: &Unit) -> &'static str {
    let n = u.server.name.to_lowercase();
    if u.server.production {
        "Production"
    } else if ["staging", "stage", "dev", "test", "qa"]
        .iter()
        .any(|k| n.contains(k))
    {
        "Staging"
    } else {
        "Personal"
    }
}

fn region_of(u: &Unit) -> Option<String> {
    u.server
        .label
        .as_ref()
        .and_then(|l| l.split(" · ").nth(1).map(str::to_string))
}

/// The rack rails down both sides of a sidebar, in Night shift.
pub fn side_rail(left: bool) -> Div {
    div()
        .absolute()
        .top_0()
        .bottom_0()
        .w(px(10.))
        .map(|d| {
            if left {
                d.left(px(4.))
            } else {
                d.right(px(4.))
            }
        })
        .bg(linear_gradient(
            90.,
            linear_color_stop(c(0x0F1214), 0.),
            linear_color_stop(c(0x1B1F22), 1.),
        ))
        .border_l_1()
        .border_r_1()
        .border_color(hsla(0., 0., 1., 0.04))
        .child(
            canvas(
                |_, _, _| (),
                |b, _, w, _| {
                    let h = f32::from(b.size.height);
                    let mut y = 10.;
                    while y < h {
                        w.paint_quad(fill(
                            Bounds::new(
                                point(b.origin.x, b.origin.y + px(y)),
                                size(b.size.width, px(4.)),
                            ),
                            hsla(0., 0., 0., 0.9),
                        ));
                        y += 22.;
                    }
                },
            )
            .size_full(),
        )
}

/// The sidebar panel behind the rack list.
pub fn side_panel(t: &Theme) -> Div {
    let dark = t.mode == Mode::Dark;
    div()
        .relative()
        .w(px(if t.rack { 272. } else { 248. }))
        .flex_none()
        .h_full()
        .border_r_1()
        .border_color(t.glass_line)
        .bg(if !t.rack {
            t.panel.into()
        } else if dark {
            linear_gradient(
                180.,
                linear_color_stop(c(0x0B0D0E), 0.),
                linear_color_stop(c(0x070809), 1.),
            )
        } else {
            linear_gradient(
                180.,
                linear_color_stop(c(0xF1EEE7), 0.),
                linear_color_stop(c(0xEAE6DD), 1.),
            )
        })
        .pt(px(14.))
        .pb(px(14.))
        .pl(px(if t.rack { 22. } else { 12. }))
        .pr(px(if t.rack { 20. } else { 12. }))
        .flex()
        .flex_col()
        .overflow_hidden()
        .when(dark && t.rack, |d| {
            d.child(side_rail(true)).child(side_rail(false))
        })
}

/// Canvas: a ring gauge with a two-colour arc, as in the design's Gauge.
pub fn ring(frac: f32, from: Hsla, to: Hsla, track: Hsla, width: f32) -> Canvas<()> {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let side = f32::from(b.size.width).min(f32::from(b.size.height));
            let r = side / 2. - width / 2. - 1.;
            let cx = f32::from(b.origin.x) + f32::from(b.size.width) / 2.;
            let cy = f32::from(b.origin.y) + f32::from(b.size.height) / 2.;
            let pt = |a: f32| point(px(cx + r * a.cos()), px(cy + r * a.sin()));
            let arc = |w: &mut Window, a0: f32, a1: f32, color: Hsla, width: f32| {
                let mut pb = PathBuilder::stroke(px(width));
                let steps = (((a1 - a0).abs() / 0.08).ceil() as usize).max(1);
                pb.move_to(pt(a0));
                for i in 1..=steps {
                    pb.line_to(pt(a0 + (a1 - a0) * i as f32 / steps as f32));
                }
                if let Ok(p) = pb.build() {
                    w.paint_path(p, color);
                }
            };
            let tau = std::f32::consts::TAU;
            let start = -std::f32::consts::FRAC_PI_2;
            arc(w, 0., tau, track, width);
            let f = frac.clamp(0., 1.);
            if f <= 0. {
                return;
            }
            // Glow under the arc, then the arc in short segments so the
            // colour can run from one end to the other.
            arc(w, start, start + tau * f, from.opacity(0.18), width + 6.);
            let segs = ((f * 48.).ceil() as usize).max(1);
            for i in 0..segs {
                let a0 = start + tau * f * i as f32 / segs as f32;
                let a1 = start + tau * f * (i + 1) as f32 / segs as f32 + 0.01;
                let k = i as f32 / segs.max(1) as f32;
                let (a, b) = (from.to_rgb(), to.to_rgb());
                let col: Hsla = Rgba {
                    r: a.r + (b.r - a.r) * k,
                    g: a.g + (b.g - a.g) * k,
                    b: a.b + (b.b - a.b) * k,
                    a: 1.,
                }
                .into();
                arc(w, a0, a1, col, width);
            }
            // Round caps.
            for (a, col) in [(start, from), (start + tau * f, to)] {
                let p = pt(a);
                w.paint_quad(
                    fill(
                        Bounds::new(
                            point(p.x - px(width / 2.), p.y - px(width / 2.)),
                            size(px(width), px(width)),
                        ),
                        col,
                    )
                    .corner_radii(px(width / 2.)),
                );
            }
        },
    )
}

/// The design's Gauge: a glowing ring, a label, a big value and a sub line.
pub fn gauge(
    t: &Theme,
    label: &'static str,
    pct: Option<f32>,
    value: String,
    unit: &'static str,
    sub: String,
    level: Severity,
) -> Div {
    let (from, to, bloom_col) = match level {
        Severity::Info => (c(0x8CF5C2), c(0x1FB872), c(GREEN).opacity(0.16)),
        Severity::Warning => (c(0xFFD27A), c(0xFF6A3D), c(0xFF9632).opacity(0.24)),
        Severity::Critical => (c(0xFF9A8B), c(0xE5383B), c(RED).opacity(0.22)),
    };
    // Daylight rings are solid and a touch deeper, like the light design.
    let (from, to) = if t.mode == Mode::Dark {
        (from, to)
    } else {
        match level {
            Severity::Info => (c(0x12A267), c(0x12A267)),
            Severity::Warning => (c(0xF5A30A), c(0xF0582A)),
            Severity::Critical => (c(0xE5484D), c(0xC8373C)),
        }
    };
    let track = if t.mode == Mode::Dark {
        hsla(0., 0., 1., 0.06)
    } else {
        hsla(0., 0., 0., 0.06)
    };
    glass(t)
        .rounded(px(12.))
        .overflow_hidden()
        .px(px(16.))
        .py(px(8.))
        .flex()
        .items_center()
        .gap(px(14.))
        .when(t.mode == Mode::Dark, |d| {
            d.child(bloom(bloom_col, 150.).left(px(-10.)).top(px(-10.)))
        })
        .child(
            div()
                .flex_none()
                .size(px(52.))
                .child(ring(pct.unwrap_or(0.) / 100., from, to, track, 7.).size_full()),
        )
        .child(
            div()
                .relative()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(px(if t.rack { 10.5 } else { 12. }))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.muted)
                        .child(crate::theme::caps(t, label)),
                )
                .child(
                    div()
                        .flex()
                        .items_baseline()
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(28.))
                                .line_height(px(31.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .child(value),
                        )
                        .child(
                            div()
                                .ml(px(3.))
                                .text_size(px(12.5))
                                .text_color(t.faint)
                                .child(unit),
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
}

// ------------------------------------------------------------------ board

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Plain,
    Hot,
    Bad,
    Ghost,
}

#[derive(Clone)]
struct Node {
    name: String,
    sub: String,
    kind: Kind,
    /// Status dot colour.
    dot: Hsla,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    /// Has a trace to the WAN or the localhost bus.
    wired: bool,
}

/// The Clean look's "What's running": a plain list instead of the circuit board.
fn services_list(
    t: &Theme,
    public: &[Node],
    local: &[Node],
    fail2ban: Option<bool>,
    exposed: bool,
    listening: usize,
) -> Div {
    let row = |n: &Node, scope: &'static str| {
        let (status, col) = match n.kind {
            Kind::Bad => ("Review", t.danger),
            Kind::Hot => ("Public", t.warn),
            Kind::Ghost => ("Info", t.faint),
            Kind::Plain => ("OK", t.ok),
        };
        div()
            .h(px(38.))
            .px(px(18.))
            .flex()
            .items_center()
            .gap(px(12.))
            .border_t_1()
            .border_color(t.glass_line)
            .child(div().flex_none().size(px(7.)).rounded_full().bg(col))
            .child(
                div()
                    .w(px(130.))
                    .flex_none()
                    .font_family(MONO)
                    .text_size(px(12.))
                    .text_color(t.ink)
                    .truncate()
                    .child(n.name.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(12.))
                    .text_color(t.muted)
                    .truncate()
                    .child(n.sub.clone()),
            )
            .child(
                div()
                    .w(px(80.))
                    .flex_none()
                    .text_size(px(11.5))
                    .text_color(t.faint)
                    .child(scope),
            )
            .child(
                div()
                    .flex_none()
                    .px(px(7.))
                    .py(px(1.))
                    .rounded(px(5.))
                    .bg(col.opacity(0.12))
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(col)
                    .child(status),
            )
    };
    let guard = match fail2ban {
        Some(true) => Some(("Login guard on (fail2ban)", t.ok)),
        Some(false) if exposed => Some(("No login guard: fail2ban is off", t.danger)),
        _ => None,
    };
    div()
        .absolute()
        .left_0()
        .right_0()
        .top(px(42.))
        .bottom_0()
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .flex_col()
                .children(public.iter().map(|n| row(n, "Internet")))
                .children(local.iter().map(|n| row(n, "Local only"))),
        )
        .child(div().flex_1())
        .child(
            div()
                .h(px(36.))
                .px(px(18.))
                .flex()
                .items_center()
                .gap(px(8.))
                .border_t_1()
                .border_color(t.glass_line)
                .text_size(px(11.5))
                .text_color(t.muted)
                .when_some(guard, |d, (text, col)| {
                    d.child(div().size(px(7.)).rounded_full().bg(col))
                        .child(div().text_color(t.ink).child(text))
                })
                .child(div().flex_1())
                .child(format!("{listening} listening")),
        )
}

/// Well-known names for ports, when the server did not tell us the process.
fn port_name(port: u16) -> &'static str {
    match port {
        22 => "sshd",
        25 | 587 | 465 => "smtp",
        53 => "dns",
        80 | 443 | 8080 | 8443 => "web",
        3000 | 8000 | 5000 | 4000 => "app",
        3306 => "mysql",
        5432 => "postgres",
        6379 => "redis",
        11211 => "memcached",
        27017 => "mongodb",
        9200 => "elasticsearch",
        5672 => "rabbitmq",
        9090 => "prometheus",
        _ => "listener",
    }
}

const BW: f32 = 600.;
const BH: f32 = 460.;

fn board_nodes(u: &Unit) -> (Vec<Node>, Vec<Node>, Vec<u16>) {
    use std::collections::BTreeMap;
    // Group listeners by process (or well-known name), public and local apart.
    let mut public: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    let mut local: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for p in &u.facts.open_ports {
        let name = p
            .process
            .clone()
            .unwrap_or_else(|| port_name(p.port).to_string());
        let m = if p.public { &mut public } else { &mut local };
        let v = m.entry(name).or_default();
        if !v.contains(&p.port) {
            v.push(p.port);
        }
    }
    let ports = |v: &[u16]| {
        v.iter()
            .map(|p| format!(":{p}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let risky = |v: &[u16]| v.iter().any(|p| ![22, 80, 443].contains(p));
    let mut col1: Vec<Node> = public
        .iter()
        .map(|(name, v)| {
            let bad = risky(v);
            let web = v.iter().any(|p| [80, 443].contains(p));
            Node {
                name: name.clone(),
                sub: if bad {
                    format!("{} · open to internet", ports(v))
                } else if web {
                    format!("{} · public website", ports(v))
                } else if v.contains(&22) {
                    format!("{} · remote login", ports(v))
                } else {
                    format!("{} · open to internet", ports(v))
                },
                kind: if bad {
                    Kind::Bad
                } else if web {
                    Kind::Hot
                } else {
                    Kind::Plain
                },
                dot: if bad { c(RED) } else { c(GREEN) },
                x: 118.,
                y: 0.,
                w: 172.,
                h: 48.,
                wired: true,
            }
        })
        .collect();
    if let Some(d) = u.facts.cert_days_left {
        col1.push(Node {
            name: "tls cert".into(),
            sub: if d < 0 {
                format!("expired {} days ago", -d)
            } else {
                format!("valid {d} more days")
            },
            kind: if d < 0 { Kind::Bad } else { Kind::Ghost },
            dot: if d < 0 { c(RED) } else { c(0x56616A) },
            x: 118.,
            y: 0.,
            w: 172.,
            h: 38.,
            wired: false,
        });
    }
    let mut col2: Vec<Node> = local
        .iter()
        .map(|(name, v)| Node {
            name: name.clone(),
            sub: format!("{} · this server only", ports(v)),
            kind: Kind::Plain,
            dot: c(GREEN),
            x: 404.,
            y: 0.,
            w: 176.,
            h: 48.,
            wired: true,
        })
        .collect();
    for f in &u.facts.failed_units {
        col2.push(Node {
            name: f.clone(),
            sub: "crashed · restarting".into(),
            kind: Kind::Bad,
            dot: c(RED),
            x: 404.,
            y: 0.,
            w: 176.,
            h: 48.,
            wired: true,
        });
    }
    // With nothing local, the public column moves to the middle.
    if col2.is_empty() {
        for n in col1.iter_mut() {
            n.x = 230.;
            n.w = 190.;
        }
    }
    // Stack each column around the middle of the board.
    for col in [&mut col1, &mut col2] {
        let gap = 22.;
        let total: f32 = col.iter().map(|n| n.h).sum::<f32>() + gap * (col.len().max(1) - 1) as f32;
        let mut y = (BH / 2. + 10. - total / 2.).max(70.);
        for n in col.iter_mut() {
            n.y = y;
            y += n.h + gap;
        }
    }
    let public_ports: Vec<u16> = u
        .facts
        .open_ports
        .iter()
        .filter(|p| p.public)
        .map(|p| p.port)
        .collect();
    (col1, col2, public_ports)
}

fn node_el(n: &Node, dark: bool) -> Div {
    let (top, bottom, border, name_col) = if !dark {
        match n.kind {
            Kind::Plain => (
                c(0xFFFFFF),
                c(0xF4F2ED),
                hsla(0., 0., 0., 0.14),
                c(0x16181A),
            ),
            Kind::Hot => (
                c(0xFFF6E2),
                c(0xFFE9BF),
                c(0xF5A30A).opacity(0.7),
                c(0x8A5A00),
            ),
            Kind::Bad => (
                c(0xFFF1F1),
                c(0xFFE0E1),
                c(0xE5484D).opacity(0.6),
                c(0x16181A),
            ),
            Kind::Ghost => (
                c(0xF7F5F0),
                c(0xF1EEE7),
                hsla(0., 0., 0., 0.12),
                c(0x5C656A),
            ),
        }
    } else {
        match n.kind {
            Kind::Plain => (
                c(0x22272A),
                c(0x0C0E10),
                hsla(0., 0., 1., 0.14),
                c(0xE7ECEC),
            ),
            Kind::Hot => (c(0x3A2410), c(0x140B05), c(AMBER).opacity(0.6), c(0xFFE7B0)),
            Kind::Bad => (c(0x3A1216), c(0x160708), c(RED).opacity(0.7), c(0xE7ECEC)),
            Kind::Ghost => (c(0x1A1E21), c(0x0C0E10), hsla(0., 0., 1., 0.1), c(0x89959A)),
        }
    };
    let sub_col = match (n.kind, dark) {
        (Kind::Hot, true) => c(0xFFC24D),
        (Kind::Bad, true) => c(0xFF9A9E),
        (Kind::Ghost, true) => c(0x56616A),
        (Kind::Plain, true) => c(0x89959A),
        (Kind::Hot, false) => c(0xB7791F),
        (Kind::Bad, false) => c(0xC8373C),
        (Kind::Ghost, false) => c(0x8E969A),
        (Kind::Plain, false) => c(0x5C656A),
    };
    div()
        .absolute()
        .left(relative(n.x / BW))
        .top(relative(n.y / BH))
        .w(px(n.w))
        .h(px(n.h))
        .px(px(12.))
        .rounded(px(5.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(top, 0.),
            linear_color_stop(bottom, 1.),
        ))
        .border_1()
        .border_color(border)
        .when(n.kind == Kind::Ghost, |d| d.border_dashed().opacity(0.75))
        .when(matches!(n.kind, Kind::Hot | Kind::Bad), |d| {
            d.shadow(vec![glow(border.opacity(0.5), 14.)])
        })
        .flex()
        .flex_col()
        .justify_center()
        .gap(px(2.))
        .font_family(MONO)
        .child(
            div()
                .flex()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.))
                        .text_color(name_col)
                        .when(n.kind == Kind::Hot, |d| d.font_weight(FontWeight::SEMIBOLD))
                        .child(n.name.clone()),
                )
                .child(
                    div()
                        .size(px(6.))
                        .rounded_full()
                        .bg(n.dot)
                        .when(n.kind != Kind::Ghost, |d| d.shadow(vec![glow(n.dot, 4.)])),
                ),
        )
        .child(
            div()
                .truncate()
                .text_size(px(9.5))
                .text_color(sub_col)
                .child(n.sub.clone()),
        )
}

/// The traces, pins and WAN connector, painted under the nodes.
fn board_canvas(col1: Vec<Node>, col2: Vec<Node>, has_public: bool, dark: bool) -> Canvas<()> {
    let grid_dot = if dark {
        hsla(0., 0., 1., 0.07)
    } else {
        hsla(0., 0., 0., 0.09)
    };
    let under = if dark {
        c(0x6B4C22).opacity(0.7)
    } else {
        c(0xF5C46B).opacity(0.45)
    };
    let pin = if dark { c(0x8A6C3A) } else { c(0xD9B36A) };
    let via_fill = if dark { c(0x050607) } else { c(0xFFFFFF) };
    let wan_fill = if dark { c(0x0C0E10) } else { c(0xFFFFFF) };
    let wan_line = if dark {
        hsla(0., 0., 1., 0.14)
    } else {
        hsla(0., 0., 0., 0.18)
    };
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let ox = f32::from(b.origin.x);
            let oy = f32::from(b.origin.y);
            let sx = f32::from(b.size.width) / BW;
            let sy = f32::from(b.size.height) / BH;
            let p = |x: f32, y: f32| point(px(ox + x * sx), px(oy + y * sy));
            // Dot grid.
            let mut y = 7.;
            while y < BH {
                let mut x = 7.;
                while x < BW {
                    let q = p(x, y);
                    w.paint_quad(
                        fill(Bounds::new(q, size(px(1.6), px(1.6))), grid_dot)
                            .corner_radii(px(0.8)),
                    );
                    x += 14. / sx.max(0.01) * sx.min(1.);
                }
                y += 14.;
            }
            let trace = |w: &mut Window, pts: &[(f32, f32)], color: Hsla| {
                for (width, col) in [(4., under), (1.4, color)] {
                    let mut pb = PathBuilder::stroke(px(width));
                    pb.move_to(p(pts[0].0, pts[0].1));
                    for &(x, y) in &pts[1..] {
                        pb.line_to(p(x, y));
                    }
                    if let Ok(path) = pb.build() {
                        w.paint_path(path, col);
                    }
                }
            };
            let via = |w: &mut Window, x: f32, y: f32| {
                let q = p(x, y);
                w.paint_quad(
                    fill(
                        Bounds::new(point(q.x - px(3.5), q.y - px(3.5)), size(px(7.), px(7.))),
                        via_fill,
                    )
                    .corner_radii(px(3.5))
                    .border_widths(px(1.4))
                    .border_color(c(0xB8863B)),
                );
            };
            let bead = |w: &mut Window, x: f32, y: f32, col: Hsla| {
                let q = p(x, y);
                w.paint_quad(
                    fill(
                        Bounds::new(point(q.x - px(3.), q.y - px(3.)), size(px(6.), px(6.))),
                        col,
                    )
                    .corner_radii(px(3.)),
                );
            };
            // Pins along the top and bottom of every chip.
            for n in col1.iter().chain(col2.iter()) {
                if n.kind == Kind::Ghost {
                    continue;
                }
                let mut x = n.x + 8.;
                while x + 4. < n.x + n.w - 8. {
                    for yy in [n.y - 6. / sy, n.y + n.h / sy] {
                        let q = p(x, yy);
                        w.paint_quad(
                            fill(Bounds::new(q, size(px(4.), px(6.))), pin).corner_radii(px(1.)),
                        );
                    }
                    x += 9. / sx;
                }
            }
            // WAN connector on the left edge.
            let wan_y = BH / 2. + 10.;
            if has_public {
                let q = p(14., wan_y - 50.);
                w.paint_quad(
                    fill(Bounds::new(q, size(px(26.), px(100. * sy))), wan_fill)
                        .corner_radii(px(3.))
                        .border_widths(px(1.))
                        .border_color(wan_line),
                );
                for k in 0..8 {
                    let q = p(30., wan_y - 43. + 12. * k as f32);
                    w.paint_quad(
                        fill(Bounds::new(q, size(px(10.), px(6.))), c(0xC9973F))
                            .corner_radii(px(1.)),
                    );
                }
            }
            // WAN to every public chip.
            let publics: Vec<&Node> = col1.iter().filter(|n| n.wired).collect();
            for (i, n) in publics.iter().enumerate() {
                let ny = n.y + n.h / 2.;
                let sy0 = wan_y - 30. + 60. * (i as f32 + 0.5) / publics.len().max(1) as f32;
                let col = if n.kind == Kind::Bad {
                    c(RED)
                } else {
                    c(AMBER)
                };
                let bend = 70. + 12. * i as f32;
                trace(w, &[(40., sy0), (bend, sy0), (bend, ny), (n.x, ny)], col);
                if (sy0 - ny).abs() > 1. {
                    via(w, bend, sy0);
                }
                bead(w, (bend + n.x) / 2., ny, c(0xFFE7B0));
            }
            // Localhost bus on the right: local services hang off it.
            if !col2.is_empty() {
                let bus_x = 380.;
                let top = col2.first().map_or(0., |n| n.y + n.h / 2.);
                let bot = col2.last().map_or(0., |n| n.y + n.h / 2.);
                let mut yy = top;
                while yy < bot {
                    let q = p(bus_x, yy);
                    w.paint_quad(fill(Bounds::new(q, size(px(1.4), px(4.))), c(0x56616A)));
                    yy += 8. / sy;
                }
                for n in &col2 {
                    let ny = n.y + n.h / 2.;
                    let col = if n.kind == Kind::Bad {
                        c(RED)
                    } else {
                        c(AMBER)
                    };
                    trace(w, &[(bus_x, ny), (n.x, ny)], col);
                    via(w, bus_x, ny);
                }
            }
        },
    )
}

impl Rackline {
    /// The rack sidebar on every server screen: one 1U blade per server,
    /// grouped by environment.
    pub fn rack_sidebar(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let mut regions = std::collections::BTreeSet::new();
        for u in &self.fleet {
            if let Some(r) = region_of(u) {
                regions.insert(r);
            }
        }
        let n = self.fleet.len();
        let worst: Vec<u32> = {
            let mut v: Vec<&Unit> = self.fleet.iter().collect();
            v.sort_by_key(|u| std::cmp::Reverse(u.status()));
            v.iter()
                .filter(|u| u.status() != Severity::Info)
                .take(3)
                .map(|u| led_hex(u.status()))
                .collect()
        };
        let query = if t.rack {
            String::new()
        } else {
            self.fields[&FieldId::RackFilter]
                .as_str()
                .trim()
                .to_lowercase()
        };
        let matches = |u: &Unit| {
            query.is_empty()
                || u.server.name.to_lowercase().contains(&query)
                || u.server.host.to_lowercase().contains(&query)
                || u.server
                    .label
                    .as_ref()
                    .is_some_and(|l| l.to_lowercase().contains(&query))
        };
        let mut shown = 0usize;
        let mut list = div().flex().flex_col();
        for group in ["Production", "Staging", "Personal"] {
            let members: Vec<usize> = (0..n)
                .filter(|&i| group_of(&self.fleet[i]) == group && matches(&self.fleet[i]))
                .collect();
            if members.is_empty() {
                continue;
            }
            shown += members.len();
            if !t.rack {
                let folded = self.collapsed.contains(group) && query.is_empty();
                let alerts = members
                    .iter()
                    .filter(|&&i| {
                        !matches!(self.fleet[i].scan, Scan::Pending)
                            && self.fleet[i].status() != Severity::Info
                    })
                    .count();
                list = list
                    .child(
                        div()
                            .id(SharedString::from(format!("grp-{group}")))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .mt(px(10.))
                            .mb(px(2.))
                            .h(px(26.))
                            .px(px(6.))
                            .rounded(px(6.))
                            .cursor_pointer()
                            .hover(move |d| d.bg(t.glass_line))
                            .child(icon(
                                if folded {
                                    "chevron-right"
                                } else {
                                    "chevron-down"
                                },
                                12.,
                                t.faint,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.muted)
                                    .child(group),
                            )
                            .when(alerts > 0 && folded, |d| {
                                d.child(div().size(px(6.)).rounded_full().bg(t.warn))
                            })
                            .child(
                                div()
                                    .min_w(px(20.))
                                    .px(px(6.))
                                    .rounded_full()
                                    .bg(t.glass_line)
                                    .flex()
                                    .justify_center()
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.muted)
                                    .child(members.len().to_string()),
                            )
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                if !this.collapsed.remove(group) {
                                    this.collapsed.insert(group);
                                }
                                cx.notify();
                            })),
                    )
                    .when(!folded, |d| {
                        d.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .children(members.into_iter().map(|i| self.blade(i, cx))),
                        )
                    });
                continue;
            }
            let mut codes: Vec<String> = members
                .iter()
                .filter_map(|&i| region_of(&self.fleet[i]))
                .collect();
            codes.dedup();
            list = list
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .pt(px(14.))
                        .pb(px(7.))
                        .px(px(4.))
                        .child(
                            div()
                                .text_size(px(9.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(if group == "Production" && t.rack {
                                    if dark {
                                        c(0xFFC24D)
                                    } else {
                                        c(0xB7791F)
                                    }
                                } else {
                                    t.muted
                                })
                                .child(group.to_uppercase()),
                        )
                        .child(div().flex_1().h(px(1.)).bg(linear_gradient(
                            90.,
                            linear_color_stop(hsla(0., 0., 1., 0.08), 0.),
                            linear_color_stop(hsla(0., 0., 1., 0.), 1.),
                        )))
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(9.5))
                                .text_color(t.faint)
                                .child(codes.join(" · ")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.))
                        .children(members.into_iter().map(|i| self.blade(i, cx))),
                );
        }

        let used: u32 = self.fleet.iter().map(|u| u.height_u as u32).sum();
        let agent = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|s| !s.is_empty());

        side_panel(&t)
            .when(!t.rack, |d| d.child(self.workspace_nav(cx)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .mb(px(4.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(if t.rack { "Rack" } else { "Servers" }),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child(if regions.is_empty() {
                                format!("{n} servers")
                            } else {
                                format!("{n} servers · {} regions", regions.len())
                            }),
                    )
                    .child(
                        div()
                            .id("side-plus")
                            .size(px(24.))
                            .rounded(px(6.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .hover(move |d| d.bg(t.glass_line))
                            .child(icon("plus", 15., t.muted))
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                this.start_add(window, cx)
                            })),
                    ),
            )
            .child(
                div()
                    .h(px(30.))
                    .mt(px(8.))
                    .mb(px(2.))
                    .px(px(10.))
                    .rounded(px(9.))
                    .bg(if !t.rack {
                        t.void
                    } else if dark {
                        c(0x060708)
                    } else {
                        c(0xFFFFFF)
                    })
                    .border_1()
                    .border_color(hsla(0., 0., if dark { 1. } else { 0. }, 0.06))
                    .shadow(vec![shadow(
                        hsla(
                            0.,
                            0.,
                            0.,
                            if !t.rack {
                                0.
                            } else if dark {
                                0.9
                            } else {
                                0.08
                            },
                        ),
                        1.,
                        3.,
                        0.,
                        true,
                    )])
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(icon("search", 13., t.faint))
                    .map(|d| {
                        if t.rack {
                            d.child(
                                div()
                                    .flex_1()
                                    .text_size(px(11.))
                                    .text_color(t.faint)
                                    .child("Filter servers"),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.))
                                    .text_color(t.faint)
                                    .child("/"),
                            )
                        } else {
                            d.child(
                                self.input(FieldId::RackFilter, false, 12., window, cx)
                                    .flex_1()
                                    .h_full()
                                    .flex()
                                    .items_center(),
                            )
                        }
                    }),
            )
            .when(t.rack, |d| {
                d.child(
                    div()
                        .id("all-servers")
                        .h(px(36.))
                        .mt(px(8.))
                        .px(px(10.))
                        .rounded(px(9.))
                        .border_1()
                        .border_color(hsla(0., 0., if dark { 1. } else { 0. }, 0.07))
                        .bg(if !t.rack {
                            t.panel
                        } else if dark {
                            c(0x111416)
                        } else {
                            c(0xFFFFFF)
                        })
                        .hover(move |d| {
                            d.bg(if !t.rack {
                                t.glass_line
                            } else if dark {
                                c(0x171B1E)
                            } else {
                                c(0xF6F3EE)
                            })
                        })
                        .flex()
                        .items_center()
                        .gap(px(9.))
                        .cursor_pointer()
                        .child(icon("rows-3", 14., t.muted))
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .child("All servers"),
                        )
                        .child(
                            div().flex().gap(px(3.)).children(
                                worst
                                    .into_iter()
                                    .map(|h| div().size(px(6.)).rounded_full().bg(c(h))),
                            ),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.faint)
                                .child(n.to_string()),
                        )
                        .on_click(
                            cx.listener(|this, _: &ClickEvent, w, cx| this.go(Screen::Rack, w, cx)),
                        ),
                )
            })
            .child(
                div()
                    .id("rack-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(list)
                    .when(!t.rack && shown == 0 && n > 0, |d| {
                        d.child(
                            div()
                                .py(px(24.))
                                .flex()
                                .flex_col()
                                .items_center()
                                .gap(px(6.))
                                .child(icon("search", 18., t.faint))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(t.muted)
                                        .child("No servers match"),
                                ),
                        )
                    })
                    .when(self.screen == Screen::Terminal, |d| {
                        d.child(self.snippets(cx))
                            .child(self.tunnels_section(window, cx))
                    })
                    .when(used < RACK_U && t.rack, |d| {
                        d.child(
                            div()
                                .id("side-add")
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                    this.start_add(window, cx)
                                }))
                                .mt(px(12.))
                                .h(px(46.))
                                .rounded(px(7.))
                                .border_1()
                                .border_dashed()
                                .border_color(if t.rack {
                                    c(AMBER).opacity(0.28)
                                } else {
                                    t.glass_line
                                })
                                .flex()
                                .items_center()
                                .justify_center()
                                .gap(px(8.))
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(if t.rack { amber_text(&t) } else { t.accent })
                                .child(icon(
                                    "plus",
                                    13.,
                                    if t.rack { amber_text(&t) } else { t.accent },
                                ))
                                .child(if t.rack {
                                    format!("Slot U{} · add a server", RACK_U - used)
                                } else {
                                    "Add a server".to_string()
                                })
                                .child(
                                    div()
                                        .font_family(MONO)
                                        .text_size(px(10.))
                                        .font_weight(FontWeight::NORMAL)
                                        .text_color(t.faint)
                                        .child("⌘N"),
                                ),
                        )
                    }),
            )
            .when(!t.rack, |d| d.child(self.workspace_footer(cx)))
            .when(t.rack, |d| {
                d.child({
                    let (col, title, sub) = if agent {
                        (t.ok, "ssh-agent connected", "keys stay in the agent")
                    } else {
                        (t.warn, "No ssh-agent", "using IdentityFile from ssh config")
                    };
                    div()
                        .mt(px(12.))
                        .rounded(px(12.))
                        .px(px(12.))
                        .py(px(10.))
                        .map(|d| {
                            if t.rack {
                                d.bg(linear_gradient(
                                    135.,
                                    linear_color_stop(col.opacity(0.10), 0.),
                                    linear_color_stop(hsla(0., 0., 1., 0.02), 1.),
                                ))
                                .border_color(col.opacity(0.22))
                            } else {
                                d.bg(t.void).border_color(t.glass_line)
                            }
                        })
                        .border_1()
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .flex_none()
                                .size(px(30.))
                                .rounded(px(9.))
                                .bg(if dark { c(0x0A0C0D) } else { c(0xFFFFFF) })
                                .border_1()
                                .border_color(hsla(0., 0., 0.5, 0.15))
                                .shadow(vec![glow(col.opacity(0.5 * t.glow), 14.)])
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(icon("key-round", 15., col)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.ink)
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .font_family(MONO)
                                        .text_size(px(9.5))
                                        .text_color(t.faint)
                                        .truncate()
                                        .child(sub),
                                ),
                        )
                })
            })
    }

    /// Snippet chips under the rack on the terminal screen.
    fn snippets(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        div()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .pt(px(18.))
                    .pb(px(8.))
                    .px(px(4.))
                    .child(
                        div()
                            .text_size(px(9.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted)
                            .child(crate::theme::caps(&t, "SNIPPETS")),
                    )
                    .child(div().flex_1().h(px(1.)).bg(linear_gradient(
                        90.,
                        linear_color_stop(hsla(0., 0., if dark { 1. } else { 0. }, 0.08), 0.),
                        linear_color_stop(hsla(0., 0., 1., 0.), 1.),
                    )))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(9.5))
                            .text_color(t.faint)
                            .child("typed, not run"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(6.))
                    .children(SNIPPETS.iter().enumerate().map(|(k, (_, cmd))| {
                        let first = k == 0;
                        div()
                            .id(SharedString::from(format!("snip-{k}")))
                            .h(px(26.))
                            .px(px(9.))
                            .rounded(px(7.))
                            .border_1()
                            .border_color(if first {
                                c(AMBER).opacity(0.4)
                            } else {
                                t.glass_line
                            })
                            .bg(if first {
                                c(AMBER).opacity(0.10)
                            } else if dark {
                                hsla(0., 0., 1., 0.02)
                            } else {
                                c(0xFFFFFF)
                            })
                            .flex()
                            .items_center()
                            .gap(px(5.))
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(if first { amber_text(&t) } else { t.muted })
                            .cursor_pointer()
                            .child(format!("⌥{}", k + 1))
                            .child(cmd.split(" |").next().unwrap_or(cmd).to_string())
                            .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                                let ix = this.selected;
                                if let Some(sh) =
                                    this.live.get_mut(&ix).and_then(|l| l.shell.as_mut())
                                {
                                    let _ = sh.input.send(rackline_ssh::ShellInput::Bytes(
                                        SNIPPETS[k].1.as_bytes().to_vec(),
                                    ));
                                }
                                this.term_focus.focus(w, cx);
                            }))
                    })),
            )
    }

    /// Second line on a sidebar blade: what this box is doing right now.
    pub fn blade_sub(&self, i: usize) -> String {
        let u = &self.fleet[i];
        let live = self.live.get(&i);
        if let Scan::Failed(why) = &u.scan {
            let w = why.to_lowercase();
            return if w.contains("changed") {
                "key changed".into()
            } else if w.contains("known_hosts") {
                "key unknown".into()
            } else {
                "no connection".into()
            };
        }
        if self.screen == Screen::Security {
            return crate::security::risk_line(u);
        }
        if let Some(l) = live {
            if l.shell.as_ref().is_some_and(|s| s.ended.is_none()) {
                return "shell open".into();
            }
            if matches!(l.link, Link::Connecting) {
                return "connecting…".into();
            }
        }
        u.server.host.clone()
    }

    /// One server in the sidebar: the design's RackUnit, a slim 1U blade.
    pub fn blade(&self, i: usize, cx: &mut Context<Self>) -> AnyElement {
        if !self.theme.rack {
            return self.blade_clean(i, cx).into_any_element();
        }
        if self.theme.mode != Mode::Dark {
            return self.blade_light(i, cx).into_any_element();
        }
        let u = &self.fleet[i];
        let active = i == self.selected;
        let status = u.status();
        let lit = c(led_hex(status));
        let pending = matches!(u.scan, Scan::Pending | Scan::Failed(_));
        let cpu = u.cpu_pct;
        let (bar_col, heights): (Hsla, [f32; 7]) = if status == Severity::Critical {
            (c(RED), [0.3, 0.55, 0.35, 0.7, 0.45, 0.6, 0.4])
        } else {
            match cpu {
                Some(v) if v >= 70 => (c(AMBER), [1., 0.85, 1., 0.85, 1., 0.85, 1.]),
                Some(v) if v >= 15 => (c(GREEN), [0.3, 0.55, 0.35, 0.7, 0.45, 0.6, 0.4]),
                _ => (c(GREEN).opacity(0.5), [0.14; 7]),
            }
        };
        let (score_top, score_bot) = match status {
            Severity::Critical => (0x1A0607, 0x250A0C),
            Severity::Warning => (0x160F04, 0x1F1606),
            Severity::Info => (0x06130C, 0x0A1C12),
        };
        let (ear_a, ear_b, face_a, face_b) = if active {
            (0x3A3329, 0x2A251E, 0x2C261E, 0x100E0B)
        } else {
            (0x2B3135, 0x1F2427, 0x22262A, 0x0D0F10)
        };
        let ear = |left: bool| {
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .w(px(14.))
                .map(|d| if left { d.left_0() } else { d.right_0() })
                .bg(linear_gradient(
                    if left { 90. } else { 270. },
                    linear_color_stop(c(ear_a), 0.),
                    linear_color_stop(c(ear_b), 1.),
                ))
                .map(|d| {
                    if left {
                        d.rounded_l(px(5.)).border_r_1()
                    } else {
                        d.rounded_r(px(5.)).border_l_1()
                    }
                })
                .border_color(c(0x060707))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .size(px(9.))
                        .rounded_full()
                        .bg(linear_gradient(
                            150.,
                            linear_color_stop(c(0xA4ACB0), 0.),
                            linear_color_stop(c(0x3E4549), 1.),
                        ))
                        .border_1()
                        .border_color(c(0x08090A))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(div().w(px(5.)).h(px(1.)).bg(c(0x101213))),
                )
        };
        div()
            .id(SharedString::from(format!("blade-{i}")))
            .relative()
            .h(px(46.))
            .flex_none()
            .when(active, |d| d.ml(px(5.)).mr(px(-5.)))
            .rounded(px(5.))
            .bg(linear_gradient(
                180.,
                linear_color_stop(c(face_a), 0.),
                linear_color_stop(c(face_b), 1.),
            ))
            .border_1()
            .border_color(if active {
                c(AMBER).opacity(0.5)
            } else {
                hsla(0., 0., 1., 0.08)
            })
            .shadow(if active {
                vec![
                    shadow(c(0xFFDCA0).opacity(0.18), 1., 0., 0., true),
                    shadow(c(AMBER).opacity(0.12), 0., 0., 1., false),
                    BoxShadow {
                        color: c(0xFF8A3D).opacity(0.5),
                        offset: point(px(-6.), px(0.)),
                        blur_radius: px(22.),
                        spread_radius: px(-6.),
                        inset: false,
                    },
                    shadow(hsla(0., 0., 0., 1.), 12., 20., -8., false),
                ]
            } else {
                vec![
                    shadow(hsla(0., 0., 1., 0.14), 1., 0., 0., true),
                    shadow(hsla(0., 0., 0., 1.), 1., 0., 0., false),
                    shadow(hsla(0., 0., 0., 0.95), 6., 12., -6., false),
                ]
            })
            .px(px(21.))
            .flex()
            .items_center()
            .gap(px(7.))
            .cursor_pointer()
            .hover(|d| d.border_color(hsla(0., 0., 1., 0.14)))
            .child(ear(true))
            .child(ear(false))
            .when(active, |d| {
                d.child(
                    div()
                        .absolute()
                        .left(px(-1.))
                        .top(px(7.))
                        .bottom(px(7.))
                        .w(px(2.))
                        .rounded(px(2.))
                        .bg(linear_gradient(
                            180.,
                            linear_color_stop(c(0xFFD27A), 0.),
                            linear_color_stop(c(0xFF6A3D), 1.),
                        ))
                        .shadow(vec![glow(c(0xFF8A3D), 10.)]),
                )
            })
            // Power ring.
            .child(
                div()
                    .flex_none()
                    .size(px(12.))
                    .rounded_full()
                    .bg(c(0x0B0D0E))
                    .border(px(1.5))
                    .border_color(lit)
                    .shadow(vec![glow(lit.opacity(0.7), 7.)])
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .mt(px(1.))
                            .w(px(1.5))
                            .h(px(4.))
                            .rounded(px(1.))
                            .bg(c(0x8A9498)),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(6.))
                    .py(px(3.))
                    .rounded(px(3.))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(c(0x0B0D0E), 0.),
                        linear_color_stop(c(0x111416), 1.),
                    ))
                    .shadow(recess())
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c(0xE7ECEC))
                            .truncate()
                            .child(u.server.name.clone()),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(9.))
                            .line_height(px(11.))
                            .text_color(c(0x6B767B))
                            .truncate()
                            .child(self.blade_sub(i)),
                    ),
            )
            // Activity strip.
            .child(
                div()
                    .flex_none()
                    .h(px(18.))
                    .p(px(2.))
                    .rounded(px(2.))
                    .bg(c(0x050606))
                    .border_1()
                    .border_color(hsla(0., 0., 1., 0.05))
                    .flex()
                    .items_end()
                    .gap(px(1.))
                    .children(heights.iter().map(|h| {
                        div()
                            .w(px(2.))
                            .h(relative(if pending { 0.14 } else { *h }))
                            .rounded(px(0.5))
                            .bg(if pending { c(0x2A2F33) } else { bar_col })
                    })),
            )
            // Score LCD.
            .child(
                div()
                    .relative()
                    .flex_none()
                    .min_w(px(24.))
                    .h(px(20.))
                    .px(px(3.))
                    .rounded(px(2.))
                    .border_2()
                    .border_color(c(0x07080A))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(c(score_top), 0.),
                        linear_color_stop(c(score_bot), 1.),
                    ))
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family(MONO)
                    .text_size(px(10.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(lit)
                    .child(if pending {
                        "--".to_string()
                    } else {
                        u.assessment.score.to_string()
                    })
                    .child(
                        div().absolute().inset_0().child(
                            stripes(2., 1., hsla(0., 0., 0., 0.28), None, false).size_full(),
                        ),
                    ),
            )
            .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                this.selected = i;
                let s = if this.screen == Screen::Rack {
                    Screen::Dashboard
                } else {
                    this.screen
                };
                this.go(s, w, cx);
                cx.notify();
            }))
            .into_any_element()
    }

    /// Daylight blade: a white card with an LED, a meter and the score.
    fn blade_light(&self, i: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let u = &self.fleet[i];
        let active = i == self.selected;
        let status = u.status();
        let pending = matches!(u.scan, Scan::Pending | Scan::Failed(_));
        let col = match status {
            Severity::Critical => c(0xE5484D),
            Severity::Warning => c(0xB98900),
            Severity::Info => c(0x12A267),
        };
        let bars: [f32; 9] = [0.4, 0.7, 0.5, 0.85, 0.55, 0.75, 0.45, 0.8, 0.6];
        let screw = || {
            div()
                .flex_none()
                .size(px(6.))
                .rounded_full()
                .bg(c(0xE3E0D9))
                .border_1()
                .border_color(c(0xCFCAC0))
        };
        div()
            .id(SharedString::from(format!("blade-{i}")))
            .relative()
            .h(px(46.))
            .flex_none()
            .px(px(8.))
            .rounded(px(8.))
            .bg(if active { c(0xFFF8E6) } else { c(0xFFFFFF) })
            .border_1()
            .border_color(if active {
                c(0xF5A30A).opacity(0.6)
            } else {
                hsla(0., 0., 0., 0.08)
            })
            .shadow(vec![shadow(hsla(0., 0., 0., 0.06), 1., 2., 0., false)])
            .flex()
            .items_center()
            .gap(px(8.))
            .cursor_pointer()
            .when(active, |d| {
                d.child(
                    div()
                        .absolute()
                        .left(px(-1.))
                        .top(px(-1.))
                        .bottom(px(-1.))
                        .w(px(3.))
                        .rounded_l(px(8.))
                        .bg(c(0xF5A30A)),
                )
            })
            .child(screw())
            .child(
                div()
                    .flex_none()
                    .size(px(9.))
                    .rounded_full()
                    .bg(col)
                    .border_2()
                    .border_color(col.opacity(0.25)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(13.))
                            .line_height(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .truncate()
                            .child(u.server.name.clone()),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .line_height(px(12.))
                            .text_color(t.faint)
                            .truncate()
                            .child(self.blade_sub(i)),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .h(px(14.))
                    .px(px(4.))
                    .py(px(2.))
                    .rounded(px(3.))
                    .bg(col.opacity(0.08))
                    .flex()
                    .items_end()
                    .gap(px(2.))
                    .children(bars.iter().map(|h| {
                        div()
                            .w(px(2.))
                            .h(relative(if pending { 0.15 } else { *h }))
                            .bg(if pending { c(0xCFCAC0) } else { col })
                    })),
            )
            .child(
                div()
                    .flex_none()
                    .min_w(px(22.))
                    .flex()
                    .justify_end()
                    .font_family(MONO)
                    .text_size(px(13.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(col)
                    .child(if pending {
                        "--".to_string()
                    } else {
                        u.assessment.score.to_string()
                    }),
            )
            .child(screw())
            .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                this.selected = i;
                let s = if this.screen == Screen::Rack {
                    Screen::Dashboard
                } else {
                    this.screen
                };
                this.go(s, w, cx);
                cx.notify();
            }))
    }

    /// One server in the sidebar, Clean look: a plain list row.
    fn blade_clean(&self, i: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let u = &self.fleet[i];
        let active = i == self.selected;
        let pending = matches!(u.scan, Scan::Pending);
        let col = if pending {
            t.faint
        } else {
            match u.status() {
                Severity::Critical => t.danger,
                Severity::Warning => t.warn,
                Severity::Info => t.ok,
            }
        };
        div()
            .id(SharedString::from(format!("blade-{i}")))
            .relative()
            .h(px(44.))
            .flex_none()
            .px(px(10.))
            .rounded(px(7.))
            .flex()
            .items_center()
            .gap(px(10.))
            .cursor_pointer()
            .map(|d| {
                if active {
                    d.bg(t.accent_soft)
                } else {
                    d.hover(move |d| d.bg(t.glass_line))
                }
            })
            .when(active, |d| {
                d.child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .top(px(10.))
                        .bottom(px(10.))
                        .w(px(3.))
                        .rounded_full()
                        .bg(t.accent),
                )
            })
            .child(div().flex_none().size(px(8.)).rounded_full().bg(col))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(13.))
                            .line_height(px(16.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.ink)
                            .truncate()
                            .child(u.server.name.clone()),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .line_height(px(13.))
                            .text_color(t.faint)
                            .truncate()
                            .child(self.blade_sub(i)),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .min_w(px(30.))
                    .h(px(20.))
                    .px(px(6.))
                    .rounded(px(5.))
                    .bg(col.opacity(0.12))
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family(MONO)
                    .text_size(px(11.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(col)
                    .child(match u.scan {
                        Scan::Pending | Scan::Failed(_) => "—".to_string(),
                        _ => u.assessment.score.to_string(),
                    }),
            )
            .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                this.selected = i;
                let s = if this.screen == Screen::Rack {
                    Screen::Dashboard
                } else {
                    this.screen
                };
                this.go(s, w, cx);
                cx.notify();
            }))
    }

    /// U number of the selected server, counted like the rack.
    pub fn u_of(&self, i: usize) -> u32 {
        let above: u32 = self.fleet[..i].iter().map(|u| u.height_u as u32).sum();
        RACK_U.saturating_sub(above)
    }

    /// Page header on the dashboard: where the box is, its name, the chips.
    fn dash_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let i = self.selected;
        let u = &self.fleet[i];
        let live = self.live.get(&i);
        let region = region_of(u).map(|r| region_name(&r));
        let mut eyebrow_text = if t.rack {
            format!("U{} · {}", self.u_of(i), group_of(u).to_uppercase())
        } else {
            group_of(u).to_uppercase()
        };
        if let Some(r) = region {
            eyebrow_text.push_str(&format!(" · {}", r.to_uppercase()));
        }
        let dot = match (u.is_demo(), live.map(|l| &l.link)) {
            (true, _) => t.faint,
            (_, Some(Link::Up)) => t.ok,
            (_, Some(Link::Failed(_))) => t.danger,
            _ => t.warn,
        };
        let mut chips: Vec<Div> = Vec::new();
        match (u.is_demo(), live.map(|l| &l.link)) {
            (true, _) => chips.push(chip(&t, "server", t.muted, "demo data".into(), t.muted)),
            (_, Some(Link::Up)) => chips.push(chip(
                &t,
                "fingerprint",
                t.ok,
                "host key verified".into(),
                t.ok,
            )),
            (_, Some(Link::Failed(why))) => {
                let w = why.to_lowercase();
                let s = if w.contains("changed") {
                    "host key changed"
                } else if w.contains("known_hosts") {
                    "host key unknown"
                } else {
                    "not connected"
                };
                chips.push(chip(&t, "shield-alert", t.danger, s.into(), t.danger));
            }
            _ => chips.push(chip(&t, "loader", t.warn, "connecting…".into(), t.muted)),
        }
        if let Some(up) = live
            .and_then(|l| l.stats.as_ref())
            .and_then(|s| s.uptime_secs)
        {
            chips.push(chip(
                &t,
                "timer",
                t.muted,
                format!("up {}", human_uptime(up)),
                t.muted,
            ));
        }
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
                            .mb(px(8.))
                            .child(
                                div()
                                    .size(px(6.))
                                    .rounded_full()
                                    .bg(dot)
                                    .shadow(vec![glow(dot, 10.)]),
                            )
                            .child(eyebrow(&t, eyebrow_text)),
                    )
                    .child(
                        div()
                            .text_size(px(46.))
                            .line_height(px(46.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .truncate()
                            .child(u.server.name.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .children(chips)
                    .child(
                        glow_button("open-terminal", "Open terminal", "⌘T").on_click(cx.listener(
                            |this, _: &ClickEvent, w, cx| this.go(Screen::Terminal, w, cx),
                        )),
                    ),
            )
    }

    /// One sentence at the top of the dashboard: is this server OK, and why.
    fn dash_summary(&self) -> Option<Div> {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        if !matches!(u.scan, Scan::Done | Scan::Demo) {
            return None;
        }
        let f = &u.facts;
        let mut services: Vec<&str> = Vec::new();
        let mut risky: Vec<String> = Vec::new();
        for p in &f.open_ports {
            let name = p.process.as_deref().unwrap_or(port_name(p.port));
            if !services.contains(&name) {
                services.push(name);
            }
            if p.public && ![22, 80, 443].contains(&p.port) {
                let s = format!("{name} :{}", p.port);
                if !risky.contains(&s) {
                    risky.push(s);
                }
            }
        }
        let worst = u.status();
        let (verdict, col) = match worst {
            Severity::Critical => ("Needs attention", t.danger),
            Severity::Warning => ("Mostly fine", t.warn),
            Severity::Info => ("Healthy", t.ok),
        };
        let mut parts: Vec<String> = vec![match services.len() {
            0 => "no services listening".into(),
            1 => "1 service running".into(),
            n => format!("{n} services running"),
        }];
        if services.is_empty() {
        } else if risky.is_empty() {
            parts.push("nothing risky open to the internet".into());
        } else {
            parts.push(format!("open to the internet: {}", risky.join(", ")));
        }
        if let Some(d) = f.cert_days_left.filter(|d| *d < 14) {
            parts.push(if d < 0 {
                "TLS certificate expired".into()
            } else {
                format!("TLS certificate expires in {d} days")
            });
        }
        if !f.failed_units.is_empty() {
            parts.push(format!("{} crashed", f.failed_units.join(", ")));
        }
        let n = u.assessment.findings.len();
        if n > 0 {
            parts.push(format!(
                "{n} thing{} to review",
                if n == 1 { "" } else { "s" }
            ));
        }
        Some(
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(14.))
                .py(px(9.))
                .rounded(px(10.))
                .bg(col.opacity(if t.mode == Mode::Dark { 0.08 } else { 0.07 }))
                .border_1()
                .border_color(col.opacity(0.28))
                .child(div().size(px(8.)).flex_none().rounded_full().bg(col))
                .child(
                    div()
                        .flex_none()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.ink)
                        .child(verdict),
                )
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.5))
                        .text_color(t.muted)
                        .child(parts.join(" · ")),
                ),
        )
    }

    fn service_board(&self) -> Div {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let u = &self.fleet[self.selected];
        let live = self.live.get(&self.selected);
        let waiting = matches!(u.scan, Scan::Pending);
        let failed = match (&u.scan, live.map(|l| &l.link)) {
            (Scan::Failed(why), _) => Some(why.clone()),
            (_, Some(Link::Failed(why))) => Some(why.clone()),
            _ => None,
        };
        let (col1, col2, public) = board_nodes(u);
        let listening = col1.iter().filter(|n| n.wired).count() + col2.len();

        let mut card = glass(&t)
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .when(t.rack, |d| {
                d.child(
                    bloom(c(0xFF8A3D).opacity(0.10), 420.)
                        .left(relative(0.42))
                        .top(relative(0.42)),
                )
            })
            .child(
                div()
                    .absolute()
                    .left(px(18.))
                    .top(px(16.))
                    .right(px(18.))
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(div().flex_1().child(eyebrow(&t, "WHAT'S RUNNING")))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(t.faint)
                            .child("programs accepting connections, and who can reach them"),
                    ),
            );

        if let Some(why) = failed {
            return card.child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.))
                    .px(px(40.))
                    .child(icon("shield-alert", 28., t.danger))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Rackline did not connect"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(t.muted)
                            .text_center()
                            .whitespace_normal()
                            .child(why),
                    ),
            );
        }
        if waiting {
            return card.child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .text_size(px(12.))
                    .text_color(t.muted)
                    .child(icon("loader", 14., t.warn))
                    .child("Reading what is listening, read-only…"),
            );
        }

        if !t.rack {
            return card.child(services_list(
                &t,
                &col1,
                &col2,
                u.facts.fail2ban_active,
                !public.is_empty(),
                listening,
            ));
        }
        let pill = match u.facts.fail2ban_active {
            Some(true) => Some(("Login guard on (fail2ban)", c(GREEN))),
            Some(false) if !public.is_empty() => Some(("No login guard: fail2ban is off", c(RED))),
            _ => None,
        };
        let board = div()
            .absolute()
            .left(px(10.))
            .right(px(10.))
            .top(px(36.))
            .bottom(px(10.))
            .child(board_canvas(col1.clone(), col2.clone(), !public.is_empty(), dark).size_full())
            .when(!public.is_empty(), |d| {
                d.child(
                    div()
                        .absolute()
                        .left(relative(0.))
                        .w(px(54.))
                        .top(relative((BH / 2. - 66.) / BH))
                        .flex()
                        .justify_center()
                        .font_family(MONO)
                        .text_size(px(9.5))
                        .text_color(t.muted)
                        .child("INTERNET"),
                )
                .child(
                    div()
                        .absolute()
                        .left(relative(0.))
                        .w(px(54.))
                        .top(relative((BH / 2. + 66.) / BH))
                        .flex()
                        .justify_center()
                        .font_family(MONO)
                        .text_size(px(9.))
                        .text_color(t.faint)
                        .child(
                            public
                                .iter()
                                .take(3)
                                .map(|p| format!(":{p}"))
                                .collect::<Vec<_>>()
                                .join(" "),
                        ),
                )
            })
            .when_some(pill, |d, (text, col)| {
                d.child(
                    div()
                        .absolute()
                        .left(relative(14. / BW))
                        .top(relative(28. / BH))
                        .h(px(26.))
                        .px(px(12.))
                        .rounded_full()
                        .bg(if dark { c(0x0C0E10) } else { c(0xFFFFFF) })
                        .border_1()
                        .border_color(col.opacity(0.4))
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .font_family(MONO)
                        .text_size(px(10.))
                        .text_color(t.ink)
                        .child(div().size(px(5.)).rounded_full().bg(col))
                        .child(text),
                )
            })
            .when(!col2.is_empty(), |d| {
                d.child(
                    div()
                        .absolute()
                        .left(relative(352. / BW))
                        .top(relative((col2[0].y - 26.) / BH))
                        .font_family(MONO)
                        .text_size(px(9.))
                        .text_color(t.faint)
                        .child("ONLY ON THIS SERVER"),
                )
            })
            .when(col1.iter().any(|n| n.wired), |d| {
                d.child(
                    div()
                        .absolute()
                        .left(relative(col1[0].x / BW))
                        .top(relative((col1[0].y - 26.) / BH))
                        .font_family(MONO)
                        .text_size(px(9.))
                        .text_color(t.faint)
                        .child("REACHABLE FROM THE INTERNET"),
                )
            })
            .children(col1.iter().map(|n| node_el(n, dark)))
            .children(col2.iter().map(|n| node_el(n, dark)))
            .when(listening == 0, |d| {
                d.child(
                    div()
                        .absolute()
                        .inset_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.))
                        .text_color(t.muted)
                        .child(
                            div()
                                .max_w(px(380.))
                                .text_center()
                                .whitespace_normal()
                                .child("No programs seem to be accepting connections. If that looks wrong, the server may lack the ss tool (package iproute2)."),
                        ),
                )
            })
            .when(listening > 0, |d| {
                let key = |col: Hsla, label: &'static str| {
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .child(div().size(px(6.)).rounded_full().bg(col))
                        .child(label)
                };
                d.child(
                    div()
                        .absolute()
                        .left(px(12.))
                        .right(px(12.))
                        .bottom(px(4.))
                        .flex()
                        .items_center()
                        .gap(px(14.))
                        .text_size(px(10.5))
                        .text_color(t.muted)
                        .child(key(c(RED), "Risky: anyone can connect"))
                        .child(key(c(AMBER), "Website, meant to be public"))
                        .child(key(c(GREEN), "Fine"))
                        .child(div().flex_1())
                        .child(
                            div()
                                .font_family(MONO)
                                .text_color(t.faint)
                                .child(format!("{listening} listening")),
                        ),
                )
            });
        card = card.child(board);
        card
    }

    fn diagnosis(&self, cx: &mut Context<Self>) -> Div {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let scanned = !matches!(u.scan, Scan::Pending | Scan::Failed(_));
        let worst = u.assessment.findings.first().filter(|_| scanned);
        let col = worst.map_or(t.ok, |f| sev_color(&t, f.severity));
        let lost: u32 = u.assessment.findings.iter().map(|f| f.cost as u32).sum();
        glass(&t)
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .px(px(16.))
            .py(px(14.))
            .border_color(col.opacity(0.3))
            .bg(linear_gradient(
                160.,
                linear_color_stop(col.opacity(0.14), 0.),
                linear_color_stop(hsla(0., 0., 1., 0.012), 0.6),
            ))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(icon("sparkles", 14., amber_text(&t)))
                    .child(eyebrow(&t, "DIAGNOSIS")),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(px(17.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.ink)
                    .child(match (scanned, worst) {
                        (false, _) => "Waiting for the read-only scan.".to_string(),
                        (true, Some(f)) => f.detail.clone(),
                        (true, None) => "Nothing to fix. Every check passed.".to_string(),
                    }),
            )
            .when(scanned && !u.assessment.findings.is_empty(), |d| {
                let n = u.assessment.findings.len();
                d.child(
                    div()
                        .mt(px(2.))
                        .flex()
                        .flex_col()
                        .gap(px(5.))
                        .font_family(MONO)
                        .text_size(px(10.))
                        .text_color(t.muted)
                        .child(
                            div()
                                .h(px(4.))
                                .rounded(px(2.))
                                .bg(hsla(0., 0., 0., 0.5))
                                .overflow_hidden()
                                .flex()
                                .children(u.assessment.findings.iter().map(|f| {
                                    let c = sev_color(&t, f.severity);
                                    div()
                                        .h_full()
                                        .w(relative(f.cost as f32 / 100.))
                                        .bg(c)
                                        .border_r_1()
                                        .border_color(hsla(0., 0., 0., 0.6))
                                })),
                        )
                        .child(
                            div()
                                .flex()
                                .text_color(t.faint)
                                .child(div().flex_1().child(format!("{n} to review")))
                                .child(
                                    div()
                                        .text_color(red_text(&t))
                                        .child(format!("-{lost} points")),
                                ),
                        ),
                )
            })
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .gap(px(8.))
                    .child(
                        small_button(&t, "diag-term", "Open terminal".into(), true).on_click(
                            cx.listener(|this, _: &ClickEvent, w, cx| {
                                this.go(Screen::Terminal, w, cx)
                            }),
                        ),
                    )
                    .child(
                        small_button(&t, "diag-rack", "Back to rack".into(), false).on_click(
                            cx.listener(|this, _: &ClickEvent, w, cx| this.go(Screen::Rack, w, cx)),
                        ),
                    ),
            )
    }

    fn pulse(&self) -> Div {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let live = self.live.get(&self.selected);
        // Live samples; a demo box gets a made-up but steady day.
        let hist: Vec<(f32, f64)> = match live {
            Some(l) => l.history.iter().copied().collect(),
            None if u.is_demo() => {
                let base = u.cpu_pct.unwrap_or(30) as f32;
                (0..HISTORY)
                    .map(|i| {
                        let x = i as f32 / HISTORY as f32;
                        let peak = (-((x - 0.55) * 14.).powi(2)).exp() * 45.;
                        let cpu = (base + (x * 19.).sin() * 6. + (x * 47.).sin() * 3. + peak)
                            .clamp(1., 100.);
                        let net = 40. + (x * 23.).sin() as f64 * 8. + peak as f64 * 1.4;
                        (cpu, net)
                    })
                    .collect()
            }
            None => Vec::new(),
        };
        let peak = hist
            .iter()
            .map(|h| h.0)
            .fold(None, |m: Option<f32>, v| Some(m.map_or(v, |m| m.max(v))));
        let net_max = hist.iter().map(|h| h.1).fold(0., f64::max).max(1.);
        let pts: Vec<(f32, f32)> = hist
            .iter()
            .enumerate()
            .map(|(i, h)| {
                (
                    (HISTORY - hist.len() + i) as f32 / (HISTORY - 1) as f32,
                    h.0 / 100.,
                )
            })
            .collect();
        let net: Vec<(f32, f32)> = hist
            .iter()
            .enumerate()
            .map(|(i, h)| {
                (
                    (HISTORY - hist.len() + i) as f32 / (HISTORY - 1) as f32,
                    (h.1 / net_max) as f32 * 0.8,
                )
            })
            .collect();
        let peak_at = hist
            .iter()
            .enumerate()
            .max_by(|a, b| a.1 .0.total_cmp(&b.1 .0))
            .map(|(i, _)| i);
        let grid = if t.mode == Mode::Dark {
            hsla(0., 0., 1., 0.05)
        } else {
            hsla(0., 0., 0., 0.06)
        };
        let chart = canvas(
            |_, _, _| (),
            move |b, _, w, _| {
                let ox = f32::from(b.origin.x);
                let oy = f32::from(b.origin.y);
                let bw = f32::from(b.size.width);
                let bh = f32::from(b.size.height);
                let p = |x: f32, y: f32| point(px(ox + x * bw), px(oy + bh - y * (bh - 6.) - 2.));
                for k in 1..3 {
                    w.paint_quad(fill(
                        Bounds::new(
                            point(px(ox + bw * k as f32 / 3.), px(oy)),
                            size(px(1.), px(bh)),
                        ),
                        grid,
                    ));
                }
                for y in [0., 0.5, 1.] {
                    let q = p(0., y);
                    w.paint_quad(fill(
                        Bounds::new(point(px(ox), q.y), size(px(bw), px(1.))),
                        grid,
                    ));
                }
                if pts.len() < 2 {
                    return;
                }
                // Network, thin blue.
                let mut pb = PathBuilder::stroke(px(1.3));
                pb.move_to(p(net[0].0, net[0].1));
                for &(x, y) in &net[1..] {
                    pb.line_to(p(x, y));
                }
                if let Ok(path) = pb.build() {
                    w.paint_path(path, c(0x6CC4FF).opacity(0.7));
                }
                // CPU area, then the glowing line.
                let mut pb = PathBuilder::fill();
                pb.move_to(p(pts[0].0, 0.));
                for &(x, y) in &pts {
                    pb.line_to(p(x, y));
                }
                pb.line_to(p(pts[pts.len() - 1].0, 0.));
                pb.close();
                if let Ok(path) = pb.build() {
                    w.paint_path(
                        path,
                        linear_gradient(
                            180.,
                            linear_color_stop(c(0xFF8A3D).opacity(0.35), 0.),
                            linear_color_stop(c(0xFF8A3D).opacity(0.), 1.),
                        ),
                    );
                }
                for (width, col) in [(5., c(0xFF8A3D).opacity(0.18)), (2., c(0xFFA24D))] {
                    let mut pb = PathBuilder::stroke(px(width));
                    pb.move_to(p(pts[0].0, pts[0].1));
                    for &(x, y) in &pts[1..] {
                        pb.line_to(p(x, y));
                    }
                    if let Ok(path) = pb.build() {
                        w.paint_path(path, col);
                    }
                }
                if let Some(i) = peak_at {
                    let q = p(pts[i].0, pts[i].1);
                    w.paint_quad(
                        fill(
                            Bounds::new(point(q.x - px(3.5), q.y - px(3.5)), size(px(7.), px(7.))),
                            c(0xFFE7B0),
                        )
                        .corner_radii(px(3.5)),
                    );
                }
            },
        );
        let span_min = HISTORY as f32 * 3. / 60.;
        let mins = |m: f32| format!("{m:.1}").replace(".5", "½").replace(".0", "");
        let now_cpu = hist.last().map(|h| h.0);
        let now_net = hist.last().map(|h| h.1);
        let legend = |sw: Div, label: String| {
            div()
                .flex()
                .items_center()
                .gap(px(6.))
                .text_size(px(11.))
                .text_color(t.muted)
                .child(sw)
                .child(label)
        };
        let axis = |s: &'static str| {
            div()
                .font_family(MONO)
                .text_size(px(9.5))
                .text_color(t.faint)
                .child(s)
        };
        glass(&t)
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .pt(px(14.))
            .px(px(18.))
            .pb(px(10.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .child(div().flex_1().child(eyebrow(
                        &t,
                        if u.is_demo() {
                            "ACTIVITY · DEMO DATA".to_string()
                        } else {
                            format!("ACTIVITY · LAST {} MIN", mins(span_min))
                        },
                    )))
                    .child(legend(
                        div().w(px(10.)).h(px(2.)).bg(linear_gradient(
                            90.,
                            linear_color_stop(c(0xFFD27A), 0.),
                            linear_color_stop(c(0xFF6A3D), 1.),
                        )),
                        match now_cpu {
                            Some(v) => format!("CPU {v:.0}% now"),
                            None => "CPU %".into(),
                        },
                    ))
                    .child(legend(
                        div().w(px(10.)).h(px(2.)).bg(c(0x6CC4FF)),
                        match now_net {
                            Some(v) if !u.is_demo() => {
                                format!("Network {}/s now", human_bytes(v as u64))
                            }
                            _ => "Network traffic".into(),
                        },
                    )),
            )
            .child(
                div()
                    .mb(px(4.))
                    .text_size(px(10.5))
                    .text_color(t.faint)
                    .child(match peak {
                        Some(p) => format!(
                            "How busy the processor is (0–100%), and data in + out. Busiest moment: {p:.0}% CPU."
                        ),
                        None => "How busy the processor is, sampled every 3 seconds once connected."
                            .into(),
                    }),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(40.))
                    .flex()
                    .gap(px(8.))
                    .child(
                        div()
                            .w(px(30.))
                            .flex_none()
                            .flex()
                            .flex_col()
                            .justify_between()
                            .items_end()
                            .child(axis("100%"))
                            .child(axis("50%"))
                            .child(axis("0%")),
                    )
                    .child(div().flex_1().min_w_0().child(chart.size_full())),
            )
            .child(
                div()
                    .mt(px(4.))
                    .pl(px(38.))
                    .flex()
                    .justify_between()
                    .font_family(MONO)
                    .text_size(px(10.))
                    .text_color(t.faint)
                    .child(format!("{} min ago", mins(span_min)))
                    .child(format!("{} min ago", mins(span_min * 2. / 3.)))
                    .child(format!("{} min ago", mins(span_min / 3.)))
                    .child("now"),
            )
    }

    fn live_audit(&self) -> Div {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        let events: Vec<(String, String)> = self
            .live
            .get(&self.selected)
            .map(|l: &Live| l.events.iter().rev().take(4).cloned().collect())
            .unwrap_or_default();
        glass(&t)
            .w(px(300.))
            .flex_none()
            .overflow_hidden()
            .px(px(16.))
            .py(px(14.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .mb(px(10.))
                    .child(
                        div()
                            .size(px(6.))
                            .rounded_full()
                            .bg(c(RED))
                            .shadow(vec![glow(c(RED), 8.)]),
                    )
                    .child(div().flex_1().child(eyebrow(&t, "WHAT RACKLINE DID")))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(9.5))
                            .text_color(t.faint)
                            .child("this session"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(7.))
                    .text_size(px(11.))
                    .when(events.is_empty(), |d| {
                        d.child(div().text_color(t.faint).child(if u.is_demo() {
                            "Demo server: nothing has run here."
                        } else {
                            "Nothing yet. Sign-ins, shells and transfers show here."
                        }))
                    })
                    .children(events.into_iter().map(|(at, what)| {
                        div()
                            .flex()
                            .gap(px(10.))
                            .child(div().font_family(MONO).text_color(t.faint).child(at))
                            .child(div().min_w_0().truncate().text_color(t.muted).child(what))
                    })),
            )
    }

    pub fn dashboard(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let u = &self.fleet[self.selected];
        // Not signed in: one focused panel that says why and how to fix it,
        // instead of gauges and charts with nothing in them.
        if !u.is_demo() && u.scan != Scan::Done {
            if let Some(notice) = self.link_notice(window, cx) {
                return div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .when(t.rack, |d| d.child(self.dash_header(cx)))
                    .child(
                        div()
                            .id("dash-connect")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .flex()
                            .justify_center()
                            .pt(px(30.))
                            .child(div().w_full().max_w(px(760.)).child(notice)),
                    );
            }
        }
        let st = self.live.get(&self.selected).and_then(|l| l.stats.clone());
        let scanned = !matches!(u.scan, Scan::Pending | Scan::Failed(_));
        let level = |v: Option<f32>| match v {
            Some(v) if v >= 90. => Severity::Critical,
            Some(v) if v >= 80. => Severity::Warning,
            _ => Severity::Info,
        };
        let mem = st
            .as_ref()
            .and_then(|s| s.mem_pct())
            .or(u.facts.mem_used_pct.map(f32::from));
        let disk = st
            .as_ref()
            .and_then(|s| s.disk_pct())
            .or(u.facts.disk_used_pct.map(f32::from));
        let mem_sub = st
            .as_ref()
            .and_then(|s| Some((s.mem_used?, s.mem_total?)))
            .map_or("of total RAM".into(), |(a, b)| {
                format!("{} of {} RAM", human_bytes(a), human_bytes(b))
            });
        let disk_sub = st
            .as_ref()
            .and_then(|s| Some((s.disk_used?, s.disk_total?)))
            .map_or("of the main disk".into(), |(a, b)| {
                format!(
                    "{} free of {}",
                    human_bytes(b.saturating_sub(a)),
                    human_bytes(b)
                )
            });
        let n = u.assessment.findings.len();
        let pct_text = |v: Option<f32>| v.map_or("--".to_string(), |v| format!("{v:.0}"));

        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.))
            .when(t.rack, |d| d.child(self.dash_header(cx)))
            .children(self.dash_summary())
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .gap(px(14.))
                    .child(self.service_board())
                    .child(
                        div()
                            .w(px(300.))
                            .flex_none()
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .child(gauge(
                                &t,
                                "MEMORY IN USE",
                                mem,
                                pct_text(mem),
                                "%",
                                mem_sub,
                                level(mem),
                            ))
                            .child(gauge(
                                &t,
                                "DISK USED  ·  /",
                                disk,
                                pct_text(disk),
                                "%",
                                disk_sub,
                                level(disk),
                            ))
                            .child(gauge(
                                &t,
                                "SECURITY SCORE",
                                scanned.then_some(u.assessment.score as f32),
                                if scanned {
                                    u.assessment.score.to_string()
                                } else {
                                    "--".into()
                                },
                                "/100",
                                if scanned {
                                    format!("higher is better · {n} to review")
                                } else {
                                    "not scanned yet".into()
                                },
                                if scanned {
                                    u.status()
                                } else {
                                    Severity::Warning
                                },
                            ))
                            .child(self.diagnosis(cx)),
                    ),
            )
            .child(
                div()
                    .h(px(166.))
                    .flex_none()
                    .flex()
                    .gap(px(14.))
                    .child(self.pulse())
                    .child(self.live_audit()),
            )
    }
}

// ------------------------------------------------------------------ terminal

impl Rackline {
    /// The path from this computer to the server, above the terminal.
    pub fn hop_strip(
        &self,
        ix: usize,
        up: bool,
        title: Option<String>,
        ended: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let u = &self.fleet[ix];
        let node_bg = if dark { c(0x0E1113) } else { c(0xFFFFFF) };
        let node = |ic: &'static str, col: Hsla, glow_on: bool, label: String, label_col: Hsla| {
            div()
                .flex_none()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .size(px(40.))
                        .rounded(px(12.))
                        .bg(node_bg)
                        .border_1()
                        .border_color(if glow_on {
                            col.opacity(0.45)
                        } else {
                            t.glass_line
                        })
                        .when(glow_on, |d| d.shadow(vec![glow(col.opacity(0.45), 14.)]))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ic, 18., col)),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(10.))
                        .text_color(label_col)
                        .child(label),
                )
        };
        let wire = |ic: &'static str, label: String, lit: bool| {
            let col = if lit { amber_text(&t) } else { t.faint };
            div()
                .flex_1()
                .min_w_0()
                .mb(px(18.))
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .justify_center()
                        .items_center()
                        .gap(px(5.))
                        .font_family(MONO)
                        .text_size(px(10.))
                        .text_color(col)
                        .child(icon(ic, 11., col))
                        .child(div().truncate().child(label)),
                )
                .child(
                    div()
                        .relative()
                        .h(px(2.))
                        .rounded(px(1.))
                        .bg(if lit {
                            linear_gradient(
                                90.,
                                linear_color_stop(c(0xFFB224).opacity(0.15), 0.),
                                linear_color_stop(c(0xFFB224).opacity(0.7), 1.),
                            )
                        } else {
                            linear_gradient(
                                90.,
                                linear_color_stop(t.faint.opacity(0.2), 0.),
                                linear_color_stop(t.faint.opacity(0.4), 1.),
                            )
                        })
                        .when(lit, |d| {
                            d.child(
                                div()
                                    .absolute()
                                    .left(relative(0.3))
                                    .top(px(-2.5))
                                    .size(px(7.))
                                    .rounded_full()
                                    .bg(c(0xFFE7B0))
                                    .shadow(vec![glow(c(0xFFB224), 6.)]),
                            )
                        }),
                )
        };
        let agent = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|s| !s.is_empty());
        let who = title.unwrap_or_else(|| u.server.user.clone());
        glass(&t)
            .px(px(22.))
            .pt(px(14.))
            .pb(px(10.))
            .flex()
            .items_center()
            .gap(px(14.))
            .child(node(
                "laptop",
                t.ink,
                false,
                "you · this computer".into(),
                t.muted,
            ))
            .child(wire(
                "key-round",
                if agent {
                    "agent key".into()
                } else {
                    "ssh key".into()
                },
                up,
            ))
            .child(node(
                "fingerprint",
                if up { t.ok } else { t.faint },
                up,
                if up {
                    "host key · verified".into()
                } else {
                    "host key · checking".into()
                },
                if up { t.ok } else { t.faint },
            ))
            .child(wire("lock", "encrypted".into(), up))
            .child(
                div()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .size(px(40.))
                            .rounded(px(12.))
                            .bg(linear_gradient(
                                180.,
                                linear_color_stop(c(0xFFC24D), 0.),
                                linear_color_stop(c(0xFF8A3D), 1.),
                            ))
                            .border_1()
                            .border_color(rgba(0xFFD27A99))
                            .shadow(vec![glow(c(0xFF8A3D).opacity(0.55), 16.)])
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c(0x1A1204))
                            .child(format!("U{}", self.u_of(ix))),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.ink)
                            .child(format!(
                                "{} · {}",
                                u.server.name,
                                if up { "key ✓" } else { who.as_str() }
                            )),
                    ),
            )
            .child(div().w(px(1.)).h(px(40.)).mx(px(4.)).bg(t.glass_line))
            .child(if ended {
                small_button(&t, "restart-shell", "New shell".into(), true)
                    .on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| this.open_shell(ix, cx)),
                    )
                    .into_any_element()
            } else {
                div()
                    .flex_none()
                    .w(px(150.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(11.))
                            .text_color(red_text(&t))
                            .child(
                                div()
                                    .size(px(6.))
                                    .rounded_full()
                                    .bg(c(RED))
                                    .shadow(vec![glow(c(RED), 8.)]),
                            )
                            .child("Session log"),
                    )
                    .child(
                        div()
                            .mt(px(3.))
                            .font_family(MONO)
                            .text_size(px(9.5))
                            .text_color(t.faint)
                            .child("sign-ins, shells, files"),
                    )
                    .into_any_element()
            })
    }

    /// Tabs over the terminal: one per server with a shell, plus size info.
    pub fn term_tabs(&self, cols: usize, rows: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let mut open: Vec<usize> = (0..self.fleet.len())
            .filter(|i| self.live.get(i).is_some_and(|l| l.shell.is_some()))
            .collect();
        if !open.contains(&self.selected) {
            open.push(self.selected);
        }
        div()
            .h(px(38.))
            .flex_none()
            .px(px(10.))
            .flex()
            .items_end()
            .gap(px(4.))
            .border_b_1()
            .border_color(t.glass_line)
            .bg(if dark {
                hsla(0., 0., 1., 0.02)
            } else {
                hsla(0., 0., 0., 0.02)
            })
            .children(open.into_iter().enumerate().map(|(k, i)| {
                let on = i == self.selected;
                let u = &self.fleet[i];
                let dot = c(led_hex(u.status()));
                div()
                    .id(SharedString::from(format!("tab-{i}")))
                    .h(px(30.))
                    .px(px(12.))
                    .rounded_t(px(8.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .font_family(MONO)
                    .text_size(px(11.))
                    .cursor_pointer()
                    .when(on, |d| {
                        d.bg(if dark { c(0x0B0D0E) } else { c(0xFFFFFF) })
                            .border_t_2()
                            .border_l_1()
                            .border_r_1()
                            .border_color(if t.rack {
                                c(AMBER).opacity(0.7)
                            } else {
                                t.glass_line
                            })
                    })
                    .child(div().size(px(6.)).rounded_full().bg(dot))
                    .child(
                        div()
                            .text_color(if on { t.ink } else { t.muted })
                            .child(u.server.name.clone()),
                    )
                    .when(k < 9, |d| {
                        d.child(
                            div()
                                .text_size(px(9.5))
                                .text_color(t.faint)
                                .child(format!("⌘{}", k + 1)),
                        )
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                        this.selected = i;
                        this.go(Screen::Terminal, w, cx);
                    }))
            }))
            .child(div().flex_1())
            .child(
                div()
                    .mb(px(9.))
                    .font_family(MONO)
                    .text_size(px(10.))
                    .text_color(t.faint)
                    .child(format!("xterm-256color · {cols}×{rows} · utf-8")),
            )
    }

    /// The panel right of the terminal: the current folder over SFTP,
    /// recent transfers and the root disk.
    pub fn term_side(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let ix = self.selected;
        let live = self.live.get(&ix);
        let fs = live.and_then(|l| l.files.as_ref());
        let transfers: Vec<(String, bool)> = live
            .map(|l| {
                l.events
                    .iter()
                    .rev()
                    .filter_map(|(_, e)| {
                        e.strip_prefix("Downloaded ")
                            .map(|n| (n.to_string(), true))
                            .or_else(|| e.strip_prefix("Uploaded ").map(|n| (n.to_string(), false)))
                    })
                    .take(3)
                    .collect()
            })
            .unwrap_or_default();
        let st = live.and_then(|l| l.stats.as_ref());
        let disk = st.and_then(|s| Some((s.disk_used?, s.disk_total?)));
        let home_rel = |p: &str| p.to_string();
        let section = |label: &'static str| {
            div()
                .text_size(px(if t.rack { 9.5 } else { 11.5 }))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.muted)
                .child(crate::theme::caps(&t, label))
        };

        let mut files = div().flex().flex_col().gap(px(2.));
        match fs {
            None => {
                files = files.child(
                    div()
                        .py(px(6.))
                        .font_family(MONO)
                        .text_size(px(10.5))
                        .text_color(t.faint)
                        .whitespace_normal()
                        .child(if self.fleet[ix].is_demo() {
                            "demo server · no files".to_string()
                        } else if let Some(e) = live.and_then(|l| l.files_err.as_ref()) {
                            format!("files unavailable: {e}. Is the sftp subsystem on?")
                        } else if live.is_some_and(|l| l.link != Link::Up) {
                            "not connected".to_string()
                        } else {
                            "opening SFTP…".to_string()
                        }),
                )
            }
            Some(fs) => {
                for (k, e) in fs.entries.iter().take(9).enumerate() {
                    let secret = crate::screens::is_secret(&e.name);
                    let (ic, col) = if e.is_dir {
                        ("folder", amber_text(&t))
                    } else if secret {
                        ("file-lock", c(RED))
                    } else {
                        ("file-text", t.muted)
                    };
                    let on = fs.selected == Some(k);
                    let right = if e.is_dir {
                        ("–".to_string(), t.faint)
                    } else if secret {
                        (
                            format!("{:04o}", e.mode.unwrap_or(0) & 0o7777),
                            if e.world_readable() { c(RED) } else { t.faint },
                        )
                    } else {
                        (human_bytes(e.size), t.faint)
                    };
                    let name = e.name.clone();
                    let is_dir = e.is_dir;
                    let cwd = fs.cwd.clone();
                    files = files.child(
                        div()
                            .id(SharedString::from(format!("tf-{k}")))
                            .h(px(26.))
                            .px(px(8.))
                            .rounded(px(7.))
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .cursor_pointer()
                            .when(on, |d| {
                                d.bg(c(AMBER).opacity(0.10))
                                    .border_1()
                                    .border_color(c(AMBER).opacity(0.35))
                            })
                            .hover(|d| d.bg(hsla(0., 0., 0.5, 0.06)))
                            .child(icon(ic, 13., col))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(MONO)
                                    .text_size(px(11.))
                                    .text_color(t.ink)
                                    .child(e.name.clone()),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.))
                                    .text_color(right.1)
                                    .child(right.0),
                            )
                            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                                if is_dir && ev.click_count() >= 2 {
                                    let dir = rackline_ssh::sftp::remote_join(&cwd, &name);
                                    this.browse(ix, dir, cx);
                                } else if let Some(fs) =
                                    this.live.get_mut(&ix).and_then(|l| l.files.as_mut())
                                {
                                    fs.selected = Some(k);
                                }
                                cx.notify();
                            })),
                    );
                }
            }
        }

        glass(&t)
            .w(px(226.))
            .flex_none()
            .overflow_hidden()
            .px(px(12.))
            .py(px(14.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .px(px(2.))
                    .child(div().flex_1().child(section("FILES")))
                    .child(
                        div()
                            .id("term-upload")
                            .cursor_pointer()
                            .child(icon("upload", 14., t.muted))
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.upload_into_cwd(ix, cx)
                            })),
                    ),
            )
            .child(
                div()
                    .mt(px(10.))
                    .mb(px(8.))
                    .px(px(2.))
                    .font_family(MONO)
                    .text_size(px(12.))
                    .text_color(t.ink)
                    .truncate()
                    .child(fs.map_or(String::new(), |f| home_rel(&f.cwd))),
            )
            .child(files)
            .child(
                div()
                    .mt(px(12.))
                    .pt(px(12.))
                    .px(px(2.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .child(div().flex_1().child(section("TRANSFERS")))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(9.5))
                            .text_color(t.faint)
                            .child("sftp"),
                    ),
            )
            .child(
                div()
                    .mt(px(8.))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .px(px(2.))
                    .when(transfers.is_empty(), |d| {
                        d.child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.5))
                                .text_color(t.faint)
                                .child("none yet"),
                        )
                    })
                    .children(transfers.into_iter().map(|(name, down)| {
                        div()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .font_family(MONO)
                                    .text_size(px(11.))
                                    .child(icon(
                                        if down { "arrow-down" } else { "arrow-up" },
                                        12.,
                                        if down { t.ok } else { amber_text(&t) },
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .text_color(t.ink)
                                            .child(name),
                                    )
                                    .child(div().text_color(t.faint).child("done")),
                            )
                            .child(div().mt(px(5.)).h(px(3.)).rounded(px(2.)).bg(if down {
                                t.ok
                            } else {
                                c(0xFFB224)
                            }))
                    })),
            )
            .child(div().flex_1())
            .child(
                div()
                    .rounded(px(10.))
                    .p(px(10.))
                    .bg(if t.mode == Mode::Dark {
                        hsla(0., 0., 0., 0.25)
                    } else {
                        hsla(0., 0., 1., 0.7)
                    })
                    .border_1()
                    .border_color(t.glass_line)
                    .child(section("DISK /"))
                    .child(
                        div()
                            .mt(px(8.))
                            .h(px(5.))
                            .rounded(px(3.))
                            .bg(hsla(0., 0., 0.5, 0.15))
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(
                                        disk.map_or(0., |(a, b)| a as f32 / b.max(1) as f32),
                                    ))
                                    .bg(linear_gradient(
                                        90.,
                                        linear_color_stop(c(0xFFD27A), 0.),
                                        linear_color_stop(c(0xFF6A3D), 1.),
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .mt(px(6.))
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child(disk.map_or("waiting for stats".into(), |(a, b)| {
                                format!("{} / {}", human_bytes(a), human_bytes(b))
                            })),
                    ),
            )
    }
}
