//! Settings (design 11). Everything here is saved inside the vault.

use gpui_kit::*;

use crate::rack::c;
use crate::store::{Glow, ThemePref, ACCENTS};
use crate::theme::{Mode, Theme};
use crate::Rackline;

impl Rackline {
    /// Rebuild the theme from the saved settings.
    pub fn apply_settings(&mut self) {
        let s = &self.data.settings;
        let mut t = match s.theme {
            ThemePref::Light => Theme::light(),
            ThemePref::Dark => Theme::dark(),
            ThemePref::System => match self.system_mode {
                Mode::Light => Theme::light(),
                Mode::Dark => Theme::dark(),
            },
        };
        let a = c(ACCENTS[s.accent.min(ACCENTS.len() - 1)]);
        if s.accent != 0 {
            t.accent = a;
            t.accent_soft = a.opacity(0.12);
            t.warn = c(ACCENTS[0]);
        }
        t.glow = match s.glow {
            Glow::Full => 1.,
            Glow::Subtle => 0.5,
            Glow::Off => 0.,
        };
        self.theme = t;
    }

    pub fn set_theme(&mut self, pref: ThemePref, cx: &mut Context<Self>) {
        self.data.settings.theme = pref;
        self.apply_settings();
        self.save_vault();
        cx.notify();
    }
}
