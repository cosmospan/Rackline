//! Design tokens. Two looks, each with a dark and a light mode:
//!
//! - **Clean** (the default): a flat, neutral console with a blue accent.
//! - **Server rack**: the original hardware look from the Doop canvas
//!   ("Night shift" dark and "Daylight"), with amber glow and metal.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use gpui_kit::{rgb, rgba, Hsla};

pub const SANS: &str = "Geist";
pub const MONO: &str = "Geist Mono";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Dark,
    Light,
}

#[derive(Clone, Copy)]
pub struct Theme {
    pub mode: Mode,
    pub void: Hsla,
    pub panel: Hsla,
    pub glass_line: Hsla,
    pub ink: Hsla,
    pub muted: Hsla,
    pub faint: Hsla,
    pub accent: Hsla,
    pub accent_soft: Hsla,
    pub ok: Hsla,
    pub warn: Hsla,
    pub danger: Hsla,
    /// 1 = full glow, 0.5 subtle, 0 off (Settings → Glow and motion).
    pub glow: f32,
    /// The Server rack look: metal, LEDs and glow. Off for the Clean look.
    pub rack: bool,
}

static RACK_LOOK: AtomicBool = AtomicBool::new(false);
static ACCENT: AtomicU32 = AtomicU32::new(0x3B82F6);

/// Remember the current look for helpers that don't get a [`Theme`].
pub fn set_current(t: &Theme) {
    RACK_LOOK.store(t.rack, Ordering::Relaxed);
    let rgba = t.accent.to_rgb();
    let hex = ((rgba.r * 255.).round() as u32) << 16
        | ((rgba.g * 255.).round() as u32) << 8
        | (rgba.b * 255.).round() as u32;
    ACCENT.store(hex, Ordering::Relaxed);
}

/// Whether the Server rack look is on.
pub fn rack_look() -> bool {
    RACK_LOOK.load(Ordering::Relaxed)
}

/// The current accent as `0xRRGGBB`.
pub fn accent_hex() -> u32 {
    ACCENT.load(Ordering::Relaxed)
}

fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}
fn ca(hex: u32) -> Hsla {
    rgba(hex).into()
}

impl Theme {
    pub fn dark() -> Self {
        Self {
            mode: Mode::Dark,
            void: c(0x050607),
            panel: c(0x111416),
            glass_line: ca(0xFFFFFF14),
            ink: c(0xE7ECEC),
            muted: c(0x89959A),
            faint: c(0x56616A),
            accent: c(0xFFB224),
            accent_soft: ca(0xFFB2241F),
            ok: c(0x3DD68C),
            warn: c(0xFFB224),
            danger: c(0xFF6369),
            glow: 1.,
            rack: true,
        }
    }

    pub fn light() -> Self {
        Self {
            mode: Mode::Light,
            void: c(0xEFECE5),
            panel: c(0xFFFFFF),
            glass_line: ca(0x16181A14),
            ink: c(0x16181A),
            muted: c(0x5C656A),
            faint: c(0x8E969A),
            accent: c(0xF5A30A),
            accent_soft: ca(0xF5A30A24),
            ok: c(0x12A267),
            warn: c(0xB98900),
            danger: c(0xE5484D),
            glow: 1.,
            rack: true,
        }
    }

    /// Clean look, dark: graphite surfaces, a calm blue accent, no glow.
    pub fn clean_dark() -> Self {
        Self {
            mode: Mode::Dark,
            void: c(0x0F1115),
            panel: c(0x171A1F),
            glass_line: ca(0xFFFFFF17),
            ink: c(0xE6E8EC),
            muted: c(0x9BA3AE),
            faint: c(0x6B7380),
            accent: c(0x4C8DFF),
            accent_soft: ca(0x4C8DFF24),
            ok: c(0x34C77B),
            warn: c(0xF2A93B),
            danger: c(0xF2555A),
            glow: 0.,
            rack: false,
        }
    }

    /// Clean look, light: cool grey page, white panels.
    pub fn clean_light() -> Self {
        Self {
            mode: Mode::Light,
            void: c(0xF4F5F7),
            panel: c(0xFFFFFF),
            glass_line: ca(0x0F172A1A),
            ink: c(0x111827),
            muted: c(0x4B5563),
            faint: c(0x8B93A1),
            accent: c(0x2563EB),
            accent_soft: ca(0x2563EB1A),
            ok: c(0x15803D),
            warn: c(0xB45309),
            danger: c(0xDC2626),
            glow: 0.,
            rack: false,
        }
    }
}
