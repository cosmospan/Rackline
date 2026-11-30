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

/// Small labels: SHOUTED in the Rack look, sentence case in Clean.
/// Only all-caps text is changed; acronyms stay upper case.
pub fn caps(t: &Theme, s: &str) -> String {
    if t.rack || s.chars().any(|c| c.is_lowercase()) {
        return s.to_string();
    }
    const KEEP: &[&str] = &[
        "SSH", "CPU", "IP", "DNS", "TLS", "UFW", "AI", "API", "URL", "HTTP", "HTTPS", "TCP", "UDP",
        "U", "OS", "ID",
    ];
    let mut out = String::with_capacity(s.len());
    let mut first = true;
    for (k, word) in s.split(' ').enumerate() {
        if k > 0 {
            out.push(' ');
        }
        let bare = word.trim_matches(|c: char| !c.is_alphanumeric());
        if KEEP.contains(&bare) || bare.is_empty() {
            out.push_str(word);
            if !bare.is_empty() {
                first = false;
            }
            continue;
        }
        let lower = word.to_lowercase();
        if first {
            let mut ch = lower.chars();
            if let Some(f) = ch.next() {
                out.extend(f.to_uppercase());
                out.push_str(ch.as_str());
            }
            first = false;
        } else {
            out.push_str(&lower);
        }
    }
    out
}

#[cfg(test)]
mod caps_tests {
    use super::*;

    #[test]
    fn sentence_case_only_in_clean() {
        let clean = Theme::clean_dark();
        assert_eq!(caps(&clean, "MEMORY IN USE"), "Memory in use");
        assert_eq!(caps(&clean, "SSH KEYS · 3 SERVERS"), "SSH keys · 3 servers");
        assert_eq!(caps(&clean, "Already mixed"), "Already mixed");
        let mut rack = Theme::clean_dark();
        rack.rack = true;
        assert_eq!(caps(&rack, "MEMORY IN USE"), "MEMORY IN USE");
    }
}
