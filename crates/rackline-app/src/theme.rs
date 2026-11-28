//! Design tokens from the Doop canvas ("Night shift" dark and "Daylight").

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
    pub accent_ink: Hsla,
    pub accent_soft: Hsla,
    pub ok: Hsla,
    pub warn: Hsla,
    pub danger: Hsla,
    pub ember: Hsla,
    // Rack hardware. Steel stays dark in both themes, like a real cabinet.
    pub steel_hi: Hsla,
    pub steel: Hsla,
    pub steel_lo: Hsla,
    pub hole: Hsla,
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
            accent_ink: c(0x1A1204),
            accent_soft: ca(0xFFB2241F),
            ok: c(0x3DD68C),
            warn: c(0xFFB224),
            danger: c(0xFF6369),
            ember: c(0xFF6A3D),
            steel_hi: c(0x2A2F33),
            steel: c(0x171A1D),
            steel_lo: c(0x0E1012),
            hole: c(0x020203),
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
            accent_ink: c(0x1A1204),
            accent_soft: ca(0xF5A30A24),
            ok: c(0x12A267),
            warn: c(0xB98900),
            danger: c(0xE5484D),
            ember: c(0xF0582A),
            steel_hi: c(0x3A4045),
            steel: c(0x23282C),
            steel_lo: c(0x15181A),
            hole: c(0x050607),
        }
    }
}
