//! A small single-line text field. The text lives in memory that is wiped
//! when it is cleared or dropped, so a master password never lingers.

use gpui_kit::prelude::*;
use gpui_kit::*;
use zeroize::Zeroizing;

use crate::theme::{Theme, MONO};

/// Which field a key press belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum FieldId {
    Unlock,
    OldPassword,
    NewPassword,
    ConfirmPassword,
    ImportFilter,
    RackFilter,
    AgentAsk,
    AgentKey,
    AgentModel,
    AgentEndpoint,
    AgentFind,
    AddHost,
    AddUser,
    AddName,
    TunnelLocal,
    TunnelRemote,
    AuthUser,
    AuthKey,
    AuthPassphrase,
    AuthPassword,
}

pub struct Field {
    pub text: Zeroizing<String>,
    pub masked: bool,
    pub focus: FocusHandle,
    pub placeholder: &'static str,
}

pub enum FieldEvent {
    None,
    Changed,
    Submit,
    Cancel,
}

impl Field {
    pub fn new(cx: &mut App, placeholder: &'static str, masked: bool) -> Self {
        Self {
            text: Zeroizing::new(String::new()),
            masked,
            // A tab stop, so Tab and Shift-Tab move between the fields on screen.
            focus: cx.focus_handle().tab_stop(true),
            placeholder,
        }
    }

    pub fn clear(&mut self) {
        // Zeroizing wipes the old buffer when it is replaced.
        self.text = Zeroizing::new(String::new());
    }

    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// Apply one key press.
    pub fn key(&mut self, ev: &KeyDownEvent, cx: &mut App) -> FieldEvent {
        let k = &ev.keystroke;
        let m = k.modifiers;
        match k.key.as_str() {
            "enter" => return FieldEvent::Submit,
            "escape" => return FieldEvent::Cancel,
            "backspace" => {
                if m.alt || m.control || m.platform {
                    // Delete the last word.
                    let t = self.text.trim_end();
                    let cut = t.rfind(char::is_whitespace).map_or(0, |i| i + 1);
                    let keep = Zeroizing::new(self.text[..cut].to_string());
                    self.text = keep;
                } else {
                    self.text.pop();
                }
                return FieldEvent::Changed;
            }
            _ => {}
        }
        if (m.platform || m.control) && k.key == "v" {
            if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                let line = t.lines().next().unwrap_or("");
                self.text.push_str(line);
                return FieldEvent::Changed;
            }
            return FieldEvent::None;
        }
        if m.platform || m.control {
            return FieldEvent::None;
        }
        if let Some(ch) = k.key_char.as_deref() {
            if !ch.chars().any(char::is_control) {
                self.text.push_str(ch);
                return FieldEvent::Changed;
            }
        }
        FieldEvent::None
    }

    /// The visible text with a caret when focused.
    pub fn view(&self, t: &Theme, window: &Window, mono: bool, size: f32) -> Div {
        let focused = self.focus.is_focused(window);
        let shown: String = if self.masked {
            "•".repeat(self.text.chars().count())
        } else {
            self.text.to_string()
        };
        let empty = shown.is_empty();
        let mut row = div()
            .flex()
            .items_center()
            .min_w_0()
            .overflow_hidden()
            .text_size(px(size))
            .when(mono || self.masked, |d| d.font_family(MONO));
        let caret = || {
            div()
                .flex_none()
                .w(px(1.5))
                .h(px(size + 4.))
                .mx(px(1.))
                .bg(t.accent)
                .rounded(px(1.))
        };
        if empty {
            if focused {
                row = row.child(caret());
            }
            row = row.child(div().text_color(t.faint).child(self.placeholder));
        } else {
            row = row.child(div().text_color(t.ink).whitespace_nowrap().child(shown));
            if focused {
                row = row.child(caret());
            }
        }
        row
    }
}
