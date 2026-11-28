//! Terminal model: VT parsing and the screen grid, independent of the UI.
//!
//! Built on `alacritty_terminal`. The view asks for a [`Snapshot`] of styled
//! runs per line and draws them; keys become bytes through [`key_bytes`].
//!
//! Security choices:
//! * OSC 52 clipboard is disabled both ways: a remote program can neither read
//!   nor silently replace what is on your clipboard.
//! * Replies the terminal must send (cursor position, device attributes) go
//!   back to the shell; nothing else does.

use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, Osc52, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color, NamedColor, Processor, Rgb};

pub const SCROLLBACK: usize = 10_000;

#[derive(Clone, Default)]
struct Listener(Arc<Mutex<Vec<Event>>>);

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        if let Ok(mut q) = self.0.lock() {
            q.push(event);
        }
    }
}

struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

/// 16 ANSI colours plus foreground and background, in the Rackline palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub fg: u32,
    pub bg: u32,
    pub ansi: [u32; 16],
}

impl Palette {
    pub const NIGHT: Palette = Palette {
        fg: 0xC9D1D3,
        bg: 0x0A0B0C,
        ansi: [
            0x1B1F22, 0xFF6369, 0x3DD68C, 0xFFB224, 0x6CC4FF, 0xC8B4FF, 0x5EE0D0, 0xC9D1D3,
            0x56616A, 0xFF9A9E, 0x6EE7A8, 0xFFD27A, 0x9AD8FF, 0xDCCFFF, 0x9AF0E4, 0xFFFFFF,
        ],
    };
    pub const DAY: Palette = Palette {
        fg: 0x16181A,
        bg: 0xFBFAF6,
        ansi: [
            0x16181A, 0xD93A40, 0x12965A, 0xB87700, 0x1F7AC2, 0x7A5AF0, 0x0F8F86, 0x5D666B,
            0x8A9296, 0xE5484D, 0x1FA86A, 0xD99100, 0x2F8FD8, 0x9278F5, 0x14A89D, 0x16181A,
        ],
    };
}

/// A run of cells on one line that share a style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub text: String,
    pub fg: u32,
    /// `None` when it is the terminal background.
    pub bg: Option<u32>,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub lines: Vec<Vec<Run>>,
    /// (row, column) on screen, when visible.
    pub cursor: Option<(usize, usize)>,
    pub scrolled_back: usize,
}

pub struct TermModel {
    term: Term<Listener>,
    parser: Processor,
    events: Listener,
    pub title: Option<String>,
    pub bell: bool,
    pub cols: usize,
    pub rows: usize,
}

impl TermModel {
    pub fn new(cols: usize, rows: usize) -> Self {
        let events = Listener::default();
        let config = Config {
            scrolling_history: SCROLLBACK,
            osc52: Osc52::Disabled,
            ..Config::default()
        };
        let term = Term::new(config, &Size { cols, rows }, events.clone());
        Self {
            term,
            parser: Processor::new(),
            events,
            title: None,
            bell: false,
            cols,
            rows,
        }
    }

    /// Feed shell output. Returns bytes the terminal must answer with.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.parser.advance(&mut self.term, bytes);
        let mut reply = Vec::new();
        let events = std::mem::take(&mut *self.events.0.lock().expect("events"));
        for e in events {
            match e {
                Event::PtyWrite(s) => reply.extend_from_slice(s.as_bytes()),
                Event::Title(t) => self.title = Some(t),
                Event::ResetTitle => self.title = None,
                Event::Bell => self.bell = true,
                // Clipboard, colour and size queries are not answered.
                _ => {}
            }
        }
        reply
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = (cols.max(2), rows.max(1));
        if (cols, rows) != (self.cols, self.rows) {
            self.cols = cols;
            self.rows = rows;
            self.term.resize(Size { cols, rows });
        }
    }

    pub fn scroll(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    pub fn app_cursor(&self) -> bool {
        self.term.mode().contains(TermMode::APP_CURSOR)
    }

    pub fn bracketed_paste(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    /// Bytes to send for a paste. Control characters that could end bracketed
    /// paste early are stripped, so pasted text can't smuggle in commands.
    pub fn paste_bytes(&self, text: &str) -> Vec<u8> {
        let clean: String = text
            .chars()
            .filter(|c| !matches!(c, '\x1b' | '\x03' | '\x04'))
            .map(|c| if c == '\n' { '\r' } else { c })
            .collect();
        if self.bracketed_paste() {
            format!("\x1b[200~{clean}\x1b[201~").into_bytes()
        } else {
            clean.into_bytes()
        }
    }

    pub fn snapshot(&self, pal: &Palette) -> Snapshot {
        let content = self.term.renderable_content();
        let offset = content.display_offset;
        let mut lines: Vec<Vec<Run>> = vec![Vec::new(); self.rows];
        for item in content.display_iter {
            let row = item.point.line.0 + offset as i32;
            if row < 0 || row as usize >= self.rows {
                continue;
            }
            let cell = &item.cell;
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let (mut fg, mut bg) = (
                resolve(cell.fg, pal, content.colors, true),
                resolve(cell.bg, pal, content.colors, false),
            );
            if cell.flags.contains(Flags::BOLD) {
                fg = brighten(cell.fg, pal).unwrap_or(fg);
            }
            if cell.flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if cell.flags.contains(Flags::DIM) {
                fg = mix(fg, bg, 0.5);
            }
            let ch = if cell.flags.contains(Flags::HIDDEN) {
                ' '
            } else {
                cell.c
            };
            let style = Run {
                text: String::new(),
                fg,
                bg: (bg != pal.bg).then_some(bg),
                bold: cell.flags.contains(Flags::BOLD),
                italic: cell.flags.contains(Flags::ITALIC),
                underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
                strike: cell.flags.contains(Flags::STRIKEOUT),
            };
            let line = &mut lines[row as usize];
            match line.last_mut() {
                Some(last) if same_style(last, &style) => last.text.push(ch),
                _ => line.push(Run {
                    text: ch.to_string(),
                    ..style
                }),
            }
        }
        // Trailing plain spaces carry nothing; drop them so lines stay short.
        for line in &mut lines {
            if let Some(last) = line.last_mut() {
                if last.bg.is_none() && !last.underline {
                    let t = last.text.trim_end_matches(' ').len();
                    last.text.truncate(t);
                    if last.text.is_empty() {
                        line.pop();
                    }
                }
            }
        }
        let cur = content.cursor.point;
        let crow = cur.line.0 + offset as i32;
        let cursor = (content.mode.contains(TermMode::SHOW_CURSOR)
            && crow >= 0
            && (crow as usize) < self.rows)
            .then_some((crow as usize, cur.column.0));
        Snapshot {
            lines,
            cursor,
            scrolled_back: offset,
        }
    }

    /// Plain text of the visible screen.
    #[cfg(test)]
    pub fn screen_text(&self) -> String {
        self.snapshot(&Palette::NIGHT)
            .lines
            .iter()
            .map(|l| l.iter().map(|r| r.text.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn same_style(a: &Run, b: &Run) -> bool {
    a.fg == b.fg
        && a.bg == b.bg
        && a.bold == b.bold
        && a.italic == b.italic
        && a.underline == b.underline
        && a.strike == b.strike
}

fn rgb(c: Rgb) -> u32 {
    (u32::from(c.r) << 16) | (u32::from(c.g) << 8) | u32::from(c.b)
}

fn resolve(
    c: Color,
    pal: &Palette,
    overrides: &alacritty_terminal::term::color::Colors,
    fg: bool,
) -> u32 {
    match c {
        Color::Spec(c) => rgb(c),
        Color::Indexed(i) => {
            if let Some(c) = overrides[i as usize] {
                return rgb(c);
            }
            indexed(i, pal)
        }
        Color::Named(n) => match n {
            NamedColor::Foreground | NamedColor::BrightForeground => pal.fg,
            NamedColor::Background => pal.bg,
            NamedColor::Cursor => pal.fg,
            NamedColor::DimForeground => mix(pal.fg, pal.bg, 0.5),
            n => {
                let i = n as usize;
                if i < 16 {
                    pal.ansi[i]
                } else if (NamedColor::DimBlack as usize..=NamedColor::DimWhite as usize)
                    .contains(&i)
                {
                    let base = pal.ansi[i - NamedColor::DimBlack as usize];
                    mix(base, pal.bg, 0.4)
                } else if fg {
                    pal.fg
                } else {
                    pal.bg
                }
            }
        },
    }
}

/// Bold text in a dark ANSI colour shows as its bright twin, like most terminals.
fn brighten(c: Color, pal: &Palette) -> Option<u32> {
    match c {
        Color::Named(n) if (n as usize) < 8 => Some(pal.ansi[n as usize + 8]),
        Color::Indexed(i) if i < 8 => Some(pal.ansi[i as usize + 8]),
        _ => None,
    }
}

/// xterm 256-colour table.
fn indexed(i: u8, pal: &Palette) -> u32 {
    match i {
        0..=15 => pal.ansi[i as usize],
        16..=231 => {
            let i = i - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + v as u32 * 40 };
            (level(i / 36) << 16) | (level(i / 6 % 6) << 8) | level(i % 6)
        }
        232..=255 => {
            let v = 8 + (i as u32 - 232) * 10;
            (v << 16) | (v << 8) | v
        }
    }
}

pub fn mix(a: u32, b: u32, t: f32) -> u32 {
    let ch = |x: u32, s: u32| -> u32 {
        let (x, y) = ((x >> s) & 0xff, (b >> s) & 0xff);
        ((x as f32 * (1.0 - t) + y as f32 * t).round() as u32) << s
    };
    ch(a, 16) | ch(a, 8) | ch(a, 0)
}

/// Bytes for a key press, or `None` when the key means nothing to a shell.
///
/// `key` uses GPUI's names (`"enter"`, `"left"`, `"a"`, ...); `ch` is the
/// typed character for printable keys.
pub fn key_bytes(
    key: &str,
    ch: Option<&str>,
    ctrl: bool,
    alt: bool,
    shift: bool,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    let csi = |s: &str| -> Vec<u8> {
        let mut v = b"\x1b".to_vec();
        v.extend_from_slice(s.as_bytes());
        v
    };
    let arrow = |c: char| -> Vec<u8> {
        if ctrl || alt || shift {
            let m = 1 + u8::from(shift) + 2 * u8::from(alt) + 4 * u8::from(ctrl);
            format!("\x1b[1;{m}{c}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{c}").into_bytes()
        } else {
            format!("\x1b[{c}").into_bytes()
        }
    };
    let out = match key {
        "enter" => b"\r".to_vec(),
        "backspace" => {
            if ctrl {
                b"\x08".to_vec()
            } else {
                b"\x7f".to_vec()
            }
        }
        "tab" => {
            if shift {
                b"\x1b[Z".to_vec()
            } else {
                b"\t".to_vec()
            }
        }
        "escape" => b"\x1b".to_vec(),
        "up" => arrow('A'),
        "down" => arrow('B'),
        "right" => arrow('C'),
        "left" => arrow('D'),
        "home" => arrow('H'),
        "end" => arrow('F'),
        "pageup" => csi("[5~"),
        "pagedown" => csi("[6~"),
        "insert" => csi("[2~"),
        "delete" => csi("[3~"),
        "f1" => csi("OP"),
        "f2" => csi("OQ"),
        "f3" => csi("OR"),
        "f4" => csi("OS"),
        "f5" => csi("[15~"),
        "f6" => csi("[17~"),
        "f7" => csi("[18~"),
        "f8" => csi("[19~"),
        "f9" => csi("[20~"),
        "f10" => csi("[21~"),
        "f11" => csi("[23~"),
        "f12" => csi("[24~"),
        "space" if ctrl => vec![0],
        _ => {
            let text: String = match ch {
                Some(c) if !c.is_empty() => c.to_string(),
                _ if key == "space" => " ".into(),
                _ if key.chars().count() == 1 => key.into(),
                _ => return None,
            };
            if ctrl {
                let c = text.chars().next()?.to_ascii_lowercase();
                let b = match c {
                    'a'..='z' => c as u8 - b'a' + 1,
                    '@' | '2' => 0,
                    '[' | '3' => 0x1b,
                    '\\' | '4' => 0x1c,
                    ']' | '5' => 0x1d,
                    '^' | '6' => 0x1e,
                    '_' | '7' | '-' => 0x1f,
                    '?' | '8' => 0x7f,
                    _ => return None,
                };
                if alt {
                    vec![0x1b, b]
                } else {
                    vec![b]
                }
            } else if alt {
                let mut v = vec![0x1b];
                v.extend_from_slice(text.as_bytes());
                v
            } else {
                text.into_bytes()
            }
        }
    };
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_and_wraps() {
        let mut t = TermModel::new(10, 3);
        t.feed(b"hello\r\nworld 1234567890");
        let s = t.screen_text();
        assert_eq!(s, "hello\nworld 1234\n567890");
    }

    #[test]
    fn colours_become_runs() {
        let mut t = TermModel::new(20, 2);
        t.feed(b"\x1b[31mred\x1b[0m ok \x1b[1;32mgo\x1b[0m");
        let snap = t.snapshot(&Palette::NIGHT);
        let l = &snap.lines[0];
        assert_eq!(l[0].text, "red");
        assert_eq!(l[0].fg, Palette::NIGHT.ansi[1]);
        assert_eq!(l[1].text, " ok ");
        assert_eq!(l[1].fg, Palette::NIGHT.fg);
        // bold green shows as bright green
        assert_eq!(l[2].text, "go");
        assert!(l[2].bold);
        assert_eq!(l[2].fg, Palette::NIGHT.ansi[10]);
    }

    #[test]
    fn truecolor_and_256() {
        let mut t = TermModel::new(10, 1);
        t.feed(b"\x1b[38;2;1;2;3mA\x1b[38;5;196mB");
        let l = &t.snapshot(&Palette::NIGHT).lines[0];
        assert_eq!(l[0].fg, 0x010203);
        assert_eq!(l[1].fg, 0xFF0000);
    }

    #[test]
    fn cursor_position_report_is_answered() {
        let mut t = TermModel::new(10, 5);
        let reply = t.feed(b"ab\x1b[6n");
        assert_eq!(reply, b"\x1b[1;3R");
    }

    #[test]
    fn osc52_cannot_touch_the_clipboard() {
        let mut t = TermModel::new(10, 2);
        // set clipboard, then ask to read it back
        let reply = t.feed(b"\x1b]52;c;aGFja2Vk\x07\x1b]52;c;?\x07");
        assert!(reply.is_empty());
        assert!(t.events.0.lock().unwrap().is_empty());
    }

    #[test]
    fn title_and_alt_screen() {
        let mut t = TermModel::new(10, 2);
        t.feed(b"\x1b]0;deploy@prod\x07shell");
        assert_eq!(t.title.as_deref(), Some("deploy@prod"));
        t.feed(b"\x1b[?1049h\x1b[Hvim");
        assert_eq!(t.screen_text(), "vim\n");
        t.feed(b"\x1b[?1049l");
        assert_eq!(t.screen_text(), "shell\n");
    }

    #[test]
    fn scrollback_and_resize() {
        let mut t = TermModel::new(10, 2);
        for i in 0..5 {
            t.feed(format!("line{i}\r\n").as_bytes());
        }
        t.scroll(2);
        let snap = t.snapshot(&Palette::NIGHT);
        assert_eq!(snap.scrolled_back, 2);
        assert_eq!(t.screen_text(), "line2\nline3");
        t.scroll_to_bottom();
        t.resize(20, 4);
        assert_eq!((t.cols, t.rows), (20, 4));
    }

    #[test]
    fn keys() {
        let k = |key, ch, ctrl, alt, shift, app| key_bytes(key, ch, ctrl, alt, shift, app);
        assert_eq!(k("enter", None, false, false, false, false).unwrap(), b"\r");
        assert_eq!(k("c", Some("c"), true, false, false, false).unwrap(), [3]);
        assert_eq!(
            k("up", None, false, false, false, false).unwrap(),
            b"\x1b[A"
        );
        assert_eq!(k("up", None, false, false, false, true).unwrap(), b"\x1bOA");
        assert_eq!(
            k("left", None, true, false, false, false).unwrap(),
            b"\x1b[1;5D"
        );
        assert_eq!(
            k("b", Some("b"), false, true, false, false).unwrap(),
            b"\x1bb"
        );
        assert_eq!(
            k("é", Some("é"), false, false, false, false).unwrap(),
            "é".as_bytes()
        );
        assert_eq!(
            k("tab", None, false, false, true, false).unwrap(),
            b"\x1b[Z"
        );
        assert_eq!(k("shift", None, false, false, true, false), None);
    }

    #[test]
    fn paste_cannot_smuggle_escapes() {
        let mut t = TermModel::new(10, 2);
        t.feed(b"\x1b[?2004h");
        let b = t.paste_bytes("ls\x1b[201~; rm -rf ~\n");
        assert_eq!(b, b"\x1b[200~ls[201~; rm -rf ~\r\x1b[201~");
    }
}
