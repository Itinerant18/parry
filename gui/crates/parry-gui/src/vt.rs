//! Terminal emulation behind a small trait so the VT engine can be swapped
//! (ADR-020: alacritty_terminal now, libghostty-vt once Zig is not a cost).
//! Output comes from parryd already scrubbed; it is rendered, never executed,
//! and terminal replies (DA, OSC 52, title) are dropped by `VoidListener`.

use alacritty_terminal::{
    Term,
    event::VoidListener,
    grid::{Dimensions, Scroll},
    index::{Column, Line},
    term::{Config, cell::Flags, test::TermSize},
    vte::ansi::{Color, NamedColor, Processor, Rgb},
};

/// One styled run of text in a visible row. Colors are 0xRRGGBB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub text: String,
    pub fg: u32,
    pub bg: Option<u32>,
    pub bold: bool,
}

pub trait VtEngine: Send {
    fn feed(&mut self, bytes: &[u8]);
    fn resize(&mut self, cols: usize, rows: usize);
    fn size(&self) -> (usize, usize);
    /// Positive scrolls back into history.
    fn scroll(&mut self, lines: i32);
    /// Visible rows, trailing blank cells trimmed.
    fn rows(&self) -> Vec<Vec<Span>>;

    /// parryd streams plain `\n` line endings without a PTY, so add the
    /// carriage return a TTY's ONLCR would have added.
    fn feed_output(&mut self, text: &str) {
        self.feed(text.replace("\r\n", "\n").replace('\n', "\r\n").as_bytes());
    }
}

pub const FG: u32 = 0xE2E8F0;

pub struct Alacritty {
    term: Term<VoidListener>,
    parser: Processor,
}

impl Alacritty {
    pub fn new(cols: usize, rows: usize) -> Self {
        let size = TermSize::new(cols.max(2), rows.max(1));
        Self {
            term: Term::new(Config::default(), &size, VoidListener),
            parser: Processor::new(),
        }
    }
}

impl VtEngine for Alacritty {
    fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.term, bytes);
        self.term.scroll_display(Scroll::Bottom);
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        if (cols, rows) != self.size() {
            self.term.resize(TermSize::new(cols.max(2), rows.max(1)));
        }
    }

    fn size(&self) -> (usize, usize) {
        (self.term.columns(), self.term.screen_lines())
    }

    fn scroll(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
    }

    fn rows(&self) -> Vec<Vec<Span>> {
        let grid = self.term.grid();
        let offset = grid.display_offset() as i32;
        (0..self.term.screen_lines() as i32)
            .map(|row| {
                let line = &grid[Line(row - offset)];
                let mut spans: Vec<Span> = Vec::new();
                let mut blank_tail = 0;
                for col in 0..self.term.columns() {
                    let cell = &line[Column(col)];
                    if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                        continue;
                    }
                    let (mut fg, mut bg) = (color(cell.fg, FG), color(cell.bg, 0));
                    if cell.flags.contains(Flags::INVERSE) {
                        (fg, bg) = (if bg == 0 { 0x0F172A } else { bg }, fg);
                    }
                    if cell.flags.contains(Flags::DIM) {
                        fg = dim(fg);
                    }
                    let bg = (bg != 0).then_some(bg);
                    let bold = cell.flags.contains(Flags::BOLD);
                    blank_tail = if cell.c == ' ' && bg.is_none() {
                        blank_tail + 1
                    } else {
                        0
                    };
                    match spans.last_mut() {
                        Some(s) if s.fg == fg && s.bg == bg && s.bold == bold => {
                            s.text.push(cell.c)
                        }
                        _ => spans.push(Span {
                            text: cell.c.into(),
                            fg,
                            bg,
                            bold,
                        }),
                    }
                }
                trim_tail(&mut spans, blank_tail);
                spans
            })
            .collect()
    }
}

fn trim_tail(spans: &mut Vec<Span>, mut n: usize) {
    while n > 0 {
        let Some(last) = spans.last_mut() else { return };
        let len = last.text.chars().count();
        if len <= n {
            n -= len;
            spans.pop();
        } else {
            let keep: String = last.text.chars().take(len - n).collect();
            last.text = keep;
            return;
        }
    }
}

fn dim(c: u32) -> u32 {
    let ch = |s: u32| ((c >> s & 0xFF) * 2 / 3) << s;
    ch(16) | ch(8) | ch(0)
}

/// Map an ANSI color to 0xRRGGBB; `default` stands in for the theme color
/// (0 means "no background").
fn color(c: Color, default: u32) -> u32 {
    match c {
        Color::Spec(Rgb { r, g, b }) => u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b),
        Color::Indexed(i) => indexed(i),
        Color::Named(n) => match n as usize {
            i @ 0..=15 => ANSI16[i],
            _ if matches!(n, NamedColor::Foreground | NamedColor::BrightForeground) => FG,
            _ if matches!(n, NamedColor::DimForeground) => dim(FG),
            _ => default,
        },
    }
}

const ANSI16: [u32; 16] = [
    0x1E293B, 0xF87171, 0x4ADE80, 0xFBBF24, 0x60A5FA, 0xC084FC, 0x38BDF8, 0xE2E8F0, 0x64748B,
    0xFCA5A5, 0x86EFAC, 0xFDE68A, 0x93C5FD, 0xD8B4FE, 0x7DD3FC, 0xF8FAFC,
];

fn indexed(i: u8) -> u32 {
    match i {
        0..=15 => ANSI16[i as usize],
        16..=231 => {
            let i = u32::from(i - 16);
            let level = |v: u32| if v == 0 { 0 } else { 55 + v * 40 };
            level(i / 36) << 16 | level(i / 6 % 6) << 8 | level(i % 6)
        }
        _ => {
            let v = 8 + u32::from(i - 232) * 10;
            v << 16 | v << 8 | v
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(vt: &Alacritty) -> Vec<String> {
        vt.rows()
            .iter()
            .map(|r| r.iter().map(|s| s.text.as_str()).collect())
            .collect()
    }

    #[test]
    fn newline_and_sgr_colors() {
        let mut vt = Alacritty::new(20, 4);
        vt.feed_output("plain\n\x1b[1;31mred\x1b[0m ok\n");
        let rows = vt.rows();
        assert_eq!(text(&vt)[..2], ["plain".to_string(), "red ok".to_string()]);
        // Without the CR fix the second line would start at column 5.
        assert_eq!(
            rows[1][0],
            Span {
                text: "red".into(),
                fg: 0xF87171,
                bg: None,
                bold: true
            }
        );
        assert_eq!(rows[1][1].fg, FG);
    }

    #[test]
    fn truecolor_256_and_inverse() {
        let mut vt = Alacritty::new(20, 2);
        vt.feed(b"\x1b[38;2;1;2;3mA\x1b[38;5;196mB\x1b[0;7mC");
        let row = &vt.rows()[0];
        assert_eq!(row[0].fg, 0x010203);
        assert_eq!(row[1].fg, 0xFF0000);
        assert_eq!((row[2].fg, row[2].bg), (0x0F172A, Some(FG)));
    }

    #[test]
    fn carriage_return_overwrites_and_clear_screen() {
        let mut vt = Alacritty::new(20, 3);
        vt.feed_output("10%\r100%\n");
        assert_eq!(text(&vt)[0], "100%");
        vt.feed(b"\x1b[2J\x1b[H");
        assert!(text(&vt).iter().all(String::is_empty));
    }

    #[test]
    fn scrollback_resize_and_bottom_on_output() {
        let mut vt = Alacritty::new(10, 2);
        vt.feed_output("a\nb\nc\n");
        assert_eq!(text(&vt), ["c", ""]);
        vt.scroll(2);
        assert_eq!(text(&vt), ["a", "b"]);
        vt.feed_output("d");
        assert_eq!(text(&vt), ["c", "d"]);
        vt.resize(30, 5);
        assert_eq!(vt.size(), (30, 5));
    }

    #[test]
    fn terminal_queries_are_ignored() {
        let mut vt = Alacritty::new(10, 2);
        // Device attributes, OSC 52 clipboard write and title change.
        vt.feed(b"\x1b[c\x1b]52;c;aGk=\x07\x1b]0;pwned\x07ok");
        assert_eq!(text(&vt)[0], "ok");
    }
}
