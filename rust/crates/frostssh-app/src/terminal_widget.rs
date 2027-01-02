//! Pure-Rust interactive VT100/ANSI/TrueColor terminal emulator widget for `egui`.
//!
//! Architecture overview:
//! 1. **Streaming ANSI normalization (`AnsiNormalizer`)**: Preprocesses incoming SSH PTY
//!    byte chunks across arbitrary packet boundaries, translating modern XTerm/ECMA-48
//!    CSI sequences not supported by `vt100` 0.15 (notably `HVP`, `REP`, `CNL`/`CPL`,
//!    `HPR`/`VPR`, `HPA`, `SCOSC`/`SCORC`, and ISO colon-separated SGR used heavily by
//!    `btop`, `htop`, and `tmux`) and intercepting `DSR`/`DA1` queries so responses can
//!    be written back to the remote host immediately.
//! 2. **Screen emulation ([`TerminalEmulatorWidget`])**: Wraps `vt100::Parser` with
//!    scrollback tracking, rectangular/line cell selection, dynamic PTY grid resizing,
//!    and keyboard/mouse/clipboard event capture returned via [`TerminalWidgetOutput`].
//! 3. **Vector glyph painting (`paint_special_glyph`)**: Draws Unicode Braille dot
//!    matrices (`U+2800..=U+28FF`), Block Elements (`U+2580..=U+259F`), and Box Drawing
//!    lines (`U+2500..=U+257F`) directly as pixel-aligned vector geometry so TUI graphs
//!    and borders stay crisp without font-metric seams.
//! 4. **Key encoding (`encode_key`)**: Translates `egui::Key` + `Modifiers` into
//!    standard VT100/XTerm escape sequences, respecting DECCKM application-cursor mode.

use egui::{Color32, CursorIcon, Event, FontId, Key, Modifiers, PointerButton, Pos2, Rect, Sense, Stroke, Vec2};
use frostssh_core::TerminalCursorStyle;
use vt100::{MouseProtocolEncoding, MouseProtocolMode};

use crate::theme::TerminalPalette;

/// Actions emitted by the terminal widget to its owning tab during a single UI frame.
#[derive(Debug, Default)]
pub struct TerminalWidgetOutput {
    /// Raw encoded keystrokes, pasted text, or escape sequences to forward to the SSH PTY.
    pub input_bytes: Vec<u8>,
    /// Present when the widget viewport changed cell grid dimensions `(cols, rows)`.
    pub resized: Option<(u16, u16)>,
    /// Selected text requested to be copied to the OS clipboard (via `Ctrl+Shift+C` or right-click).
    pub copy_text: Option<String>,
    /// Set to `true` when the user triggers paste (`Ctrl+Shift+V` or right-click without selection).
    pub request_paste: bool,
    /// Relative zoom step requested via `Ctrl++` / `Ctrl+-` (`+1` or `-1` per keypress).
    pub font_size_delta: i16,
}

/// Streaming ANSI/CSI preprocessor that translates modern XTerm/ECMA-48 sequences not
/// natively handled by `vt100` 0.15 (such as `CSI row;col f` HVP used extensively by `btop`,
/// `CSI n b` REP, `CSI n E/F/a/e/\``, `CSI s/u`, `ESC E`, and colon-separated SGR)
/// into equivalent `vt100`-supported sequences, while preserving split escape sequences
/// across SSH packet boundaries.
struct AnsiNormalizer {
    /// Current byte-level parser state carried across incoming SSH chunks.
    state: NormState,
    /// Parameter bytes accumulated after `ESC [` until the final byte (`0x40..=0x7E`).
    csi_buf: Vec<u8>,
    /// Payload bytes accumulated after `ESC ]` (`OSC`) until `BEL` (`0x07`) or `ST` (`ESC \`).
    osc_buf: Vec<u8>,
    /// Partial multi-byte UTF-8 sequence buffer used to decode `last_char` for `REP`.
    utf8_buf: Vec<u8>,
    /// Expected total byte length (`2..=4`) of the in-progress UTF-8 scalar, or `0` if idle.
    utf8_expected: usize,
    /// Most recently printed printable Unicode scalar, repeated by `CSI n b` (`REP`).
    last_char: Option<char>,
    /// Whether the VT100 `G0` character set is designated to DEC Special Graphics (`ESC ( 0`).
    g0_dec_graphics: bool,
    /// Whether the VT100 `G1` character set is designated to DEC Special Graphics (`ESC ) 0`).
    g1_dec_graphics: bool,
    /// Whether `GL` currently invokes `G1` (`SO` `0x0E`) instead of `G0` (`SI` `0x0F`).
    gl_uses_g1: bool,
}

/// Byte-level state machine for [`AnsiNormalizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NormState {
    /// Outside any escape sequence; bytes pass through verbatim while tracking `last_char`.
    Normal,
    /// Saw `0x1B` (`ESC`) and waiting for the introducer byte (e.g. `[` for CSI or `E` for NEL).
    Esc,
    /// Saw `ESC (`, `ESC )`, `ESC *`, or `ESC +` and waiting for the character-set designator byte.
    EscCharset(u8),
    /// Inside a CSI sequence (`ESC [`), accumulating parameter/intermediate bytes until final byte.
    Csi,
    /// Inside an OSC sequence (`ESC ]`), accumulating payload until `BEL` (`0x07`) or `ST` (`ESC \`).
    Osc,
    /// Saw `0x1B` inside [`NormState::Osc`]; waiting for `\` to complete `ST`.
    OscEsc,
}

/// Terminator used by an incoming OSC query, echoed back in the terminal's response so both
/// legacy (`BEL`-expecting) and modern (`ST`-expecting) Vim/TUI builds parse the reply cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OscTerminator {
    /// Terminated with ASCII BEL (`0x07`).
    Bel,
    /// Terminated with String Terminator (`ESC \`).
    St,
}

impl OscTerminator {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Bel => b"\x07",
            Self::St => b"\x1b\\",
        }
    }
}

/// Output actions produced by [`AnsiNormalizer::feed`] in strict stream order.
enum NormAction {
    /// Normalized byte chunk ready to feed into `vt100::Parser::process`.
    Emit(Vec<u8>),
    /// Remote requested `DSR` (`CSI 6 n`); flush prior bytes first so cursor coords are accurate.
    QueryCursorPosition,
    /// Remote requested `DA1` (`CSI c` / `CSI 0 c`); reply with VT220/ANSI device attributes.
    QueryDeviceAttributes,
    /// Remote requested `DA2` (`CSI > c` / `CSI > 0 c`); reply with XTerm version attributes
    /// so Vim/Neovim enable `OSC 10`/`11` foreground/background auto-detection.
    QuerySecondaryDeviceAttributes,
    /// Remote requested `OSC 10 ; ?` default foreground color.
    QueryForegroundColor(OscTerminator),
    /// Remote requested `OSC 11 ; ?` default background color (used by Vim for `bg=dark`/`bg=light`).
    QueryBackgroundColor(OscTerminator),
}

impl AnsiNormalizer {
    /// Creates a fresh streaming normalizer in [`NormState::Normal`].
    fn new() -> Self {
        Self {
            state: NormState::Normal,
            csi_buf: Vec::with_capacity(64),
            osc_buf: Vec::with_capacity(64),
            utf8_buf: Vec::with_capacity(4),
            utf8_expected: 0,
            last_char: None,
            g0_dec_graphics: false,
            g1_dec_graphics: false,
            gl_uses_g1: false,
        }
    }

    /// Resets all in-flight escape/UTF-8 buffers and character-set state.
    fn reset(&mut self) {
        self.state = NormState::Normal;
        self.csi_buf.clear();
        self.osc_buf.clear();
        self.utf8_buf.clear();
        self.utf8_expected = 0;
        self.last_char = None;
        self.g0_dec_graphics = false;
        self.g1_dec_graphics = false;
        self.gl_uses_g1 = false;
    }

    /// Returns `true` when the currently active `GL` character set is DEC Special Graphics.
    fn active_dec_graphics(&self) -> bool {
        if self.gl_uses_g1 {
            self.g1_dec_graphics
        } else {
            self.g0_dec_graphics
        }
    }

    /// Processes an incoming byte chunk into normalized output segments and optional terminal queries.
    ///
    /// Terminal queries (`DSR` / `DA1`) flush buffered bytes before emitting the query
    /// action so `vt100` updates its cursor state prior to generating the reply.
    fn feed(&mut self, input: &[u8]) -> Vec<NormAction> {
        let mut actions: Vec<NormAction> = Vec::new();
        let mut out = Vec::with_capacity(input.len());

        let flush_out = |out: &mut Vec<u8>, actions: &mut Vec<NormAction>| {
            if !out.is_empty() {
                actions.push(NormAction::Emit(std::mem::take(out)));
            }
        };

        for &b in input {
            match self.state {
                NormState::Normal => {
                    if b == 0x1B {
                        self.utf8_buf.clear();
                        self.utf8_expected = 0;
                        self.state = NormState::Esc;
                    } else if b == 0x0E {
                        // SO (Shift Out): invoke G1 into GL (used by ncurses/iftop ACS).
                        self.utf8_buf.clear();
                        self.utf8_expected = 0;
                        self.gl_uses_g1 = true;
                    } else if b == 0x0F {
                        // SI (Shift In): restore G0 into GL.
                        self.utf8_buf.clear();
                        self.utf8_expected = 0;
                        self.gl_uses_g1 = false;
                    } else if self.active_dec_graphics()
                        && let Some(ch) = dec_special_graphics(b)
                    {
                        self.utf8_buf.clear();
                        self.utf8_expected = 0;
                        self.last_char = Some(ch);
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    } else {
                        self.track_last_char(b);
                        out.push(b);
                    }
                }
                NormState::Esc => match b {
                    b'[' => {
                        self.csi_buf.clear();
                        self.state = NormState::Csi;
                    }
                    b']' => {
                        self.osc_buf.clear();
                        self.state = NormState::Osc;
                    }
                    b'(' | b')' | b'*' | b'+' => {
                        self.state = NormState::EscCharset(b);
                    }
                    b'E' => {
                        // ESC E (NEL - Next Line) -> CR + LF
                        out.extend_from_slice(b"\r\n");
                        self.state = NormState::Normal;
                    }
                    b'c' => {
                        // ESC c (RIS - Full Reset): reset charset designations and pass through.
                        self.g0_dec_graphics = false;
                        self.g1_dec_graphics = false;
                        self.gl_uses_g1 = false;
                        out.push(0x1B);
                        out.push(b'c');
                        self.state = NormState::Normal;
                    }
                    _ => {
                        out.push(0x1B);
                        out.push(b);
                        self.state = NormState::Normal;
                    }
                },
                NormState::EscCharset(slot) => {
                    // Designate G0 (`(`) or G1 (`)`) to DEC Special Graphics (`0`) or ASCII (`B`, etc.).
                    match slot {
                        b'(' => self.g0_dec_graphics = b == b'0',
                        b')' => self.g1_dec_graphics = b == b'0',
                        _ => {}
                    }
                    self.state = NormState::Normal;
                }
                NormState::Csi => {
                    if (0x40..=0x7E).contains(&b) {
                        // Final byte of CSI sequence
                        let final_byte = b;
                        let params_bytes = std::mem::take(&mut self.csi_buf);
                        self.state = NormState::Normal;
                        self.handle_csi(
                            &params_bytes,
                            final_byte,
                            &mut out,
                            &mut actions,
                            flush_out,
                        );
                    } else if b == 0x1B {
                        // Aborted CSI, start new ESC
                        self.csi_buf.clear();
                        self.state = NormState::Esc;
                    } else if self.csi_buf.len() < 256 {
                        self.csi_buf.push(b);
                    } else {
                        // Guard against malformed unbounded sequences
                        self.csi_buf.clear();
                        self.state = NormState::Normal;
                    }
                }
                NormState::Osc => {
                    if b == 0x07 {
                        let payload = std::mem::take(&mut self.osc_buf);
                        self.state = NormState::Normal;
                        self.handle_osc(&payload, OscTerminator::Bel, &mut out, &mut actions, flush_out);
                    } else if b == 0x1B {
                        self.state = NormState::OscEsc;
                    } else if self.osc_buf.len() < 512 {
                        self.osc_buf.push(b);
                    } else {
                        // Large non-query OSC (e.g. OSC 52 clipboard): flush verbatim to vt100.
                        out.extend_from_slice(b"\x1b]");
                        out.extend_from_slice(&self.osc_buf);
                        out.push(b);
                        self.osc_buf.clear();
                        self.state = NormState::Normal;
                    }
                }
                NormState::OscEsc => {
                    if b == b'\\' {
                        let payload = std::mem::take(&mut self.osc_buf);
                        self.state = NormState::Normal;
                        self.handle_osc(&payload, OscTerminator::St, &mut out, &mut actions, flush_out);
                    } else {
                        // Aborted OSC followed by a new ESC sequence.
                        out.extend_from_slice(b"\x1b]");
                        out.extend_from_slice(&self.osc_buf);
                        self.osc_buf.clear();
                        if b == b'[' {
                            self.csi_buf.clear();
                            self.state = NormState::Csi;
                        } else if b == b']' {
                            self.state = NormState::Osc;
                        } else {
                            out.push(0x1B);
                            out.push(b);
                            self.state = NormState::Normal;
                        }
                    }
                }
            }
        }

        flush_out(&mut out, &mut actions);
        actions
    }

    /// Incrementally decodes printable ASCII and multi-byte UTF-8 scalars from the byte
    /// stream so `CSI n b` (`REP`) knows which character to repeat even for box-drawing
    /// or Braille glyphs split across SSH packets.
    fn track_last_char(&mut self, b: u8) {
        // Control bytes (`C0` and `DEL`) are non-printable and abort any partial UTF-8 sequence.
        if b < 0x20 || b == 0x7F {
            self.utf8_buf.clear();
            self.utf8_expected = 0;
            return;
        }
        if b < 0x80 {
            self.utf8_buf.clear();
            self.utf8_expected = 0;
            self.last_char = Some(b as char);
            return;
        }
        // UTF-8 leading byte bit patterns: 110xxxxx (2B), 1110xxxx (3B), 11110xxx (4B).
        if (b & 0xE0) == 0xC0 {
            self.utf8_buf.clear();
            self.utf8_buf.push(b);
            self.utf8_expected = 2;
        } else if (b & 0xF0) == 0xE0 {
            self.utf8_buf.clear();
            self.utf8_buf.push(b);
            self.utf8_expected = 3;
        } else if (b & 0xF8) == 0xF0 {
            self.utf8_buf.clear();
            self.utf8_buf.push(b);
            self.utf8_expected = 4;
        } else if (b & 0xC0) == 0x80 && self.utf8_expected > 0 {
            // UTF-8 continuation byte (`10xxxxxx`).
            self.utf8_buf.push(b);
            if self.utf8_buf.len() == self.utf8_expected {
                if let Ok(s) = std::str::from_utf8(&self.utf8_buf) {
                    self.last_char = s.chars().next();
                }
                self.utf8_buf.clear();
                self.utf8_expected = 0;
            }
        } else {
            self.utf8_buf.clear();
            self.utf8_expected = 0;
        }
    }

    /// Intercepts `OSC 10 ; ?` (foreground color) and `OSC 11 ; ?` (background color) queries
    /// used by Vim/Neovim to auto-detect dark vs. light terminal themes, forwarding all other
    /// OSC sequences (titles, hyperlinks, etc.) verbatim to `vt100`.
    fn handle_osc<F>(
        &self,
        payload: &[u8],
        term: OscTerminator,
        out: &mut Vec<u8>,
        actions: &mut Vec<NormAction>,
        flush_out: F,
    ) where
        F: Fn(&mut Vec<u8>, &mut Vec<NormAction>),
    {
        match payload {
            b"10;?" => {
                flush_out(out, actions);
                actions.push(NormAction::QueryForegroundColor(term));
            }
            b"11;?" => {
                flush_out(out, actions);
                actions.push(NormAction::QueryBackgroundColor(term));
            }
            _ => {
                out.extend_from_slice(b"\x1b]");
                out.extend_from_slice(payload);
                out.extend_from_slice(term.as_bytes());
            }
        }
    }

    /// Translates a completed CSI sequence into `vt100`-compatible bytes or a query action.
    ///
    /// Sequences carrying private parameter prefixes (`?`, `>`, `<`, `=`) are forwarded
    /// untouched (except `DA2` `CSI > c` / `CSI > 0 c`, which is answered for Vim/XTerm
    /// capability detection) so DEC private modes reach `vt100` unmodified.
    fn handle_csi<F>(
        &self,
        params: &[u8],
        final_byte: u8,
        out: &mut Vec<u8>,
        actions: &mut Vec<NormAction>,
        flush_out: F,
    ) where
        F: Fn(&mut Vec<u8>, &mut Vec<NormAction>),
    {
        // DA2 (CSI > c / CSI > 0 c) -> Secondary Device Attributes (needed by Vim before OSC 11)
        if final_byte == b'c' && (params == b">" || params == b">0") {
            flush_out(out, actions);
            actions.push(NormAction::QuerySecondaryDeviceAttributes);
            return;
        }

        let has_private_prefix = params
            .first()
            .is_some_and(|&c| matches!(c, b'?' | b'>' | b'<' | b'='));

        if !has_private_prefix {
            match final_byte {
                // HVP (CSI row;col f) -> CUP (CSI row;col H) [heavily used by btop!]
                b'f' => {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(params);
                    out.push(b'H');
                    return;
                }
                // REP (CSI n b) -> repeat last printed character n times
                b'b' => {
                    if let Some(ch) = self.last_char {
                        let count = parse_first_param(params, 1).min(4096);
                        let mut buf = [0u8; 4];
                        let encoded = ch.encode_utf8(&mut buf).as_bytes();
                        for _ in 0..count {
                            out.extend_from_slice(encoded);
                        }
                    }
                    return;
                }
                // CNL (CSI n E) -> CUD n + CR
                b'E' => {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(params);
                    out.extend_from_slice(b"B\r");
                    return;
                }
                // CPL (CSI n F) -> CUU n + CR
                b'F' => {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(params);
                    out.extend_from_slice(b"A\r");
                    return;
                }
                // HPR (CSI n a) -> CUF n
                b'a' => {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(params);
                    out.push(b'C');
                    return;
                }
                // VPR (CSI n e) -> CUD n
                b'e' => {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(params);
                    out.push(b'B');
                    return;
                }
                // HPA (CSI n `) -> CHA (CSI n G)
                b'`' => {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(params);
                    out.push(b'G');
                    return;
                }
                // SCOSC (CSI s) -> DECSC (ESC 7)
                b's' if params.is_empty() => {
                    out.extend_from_slice(b"\x1b7");
                    return;
                }
                // SCORC (CSI u) -> DECRC (ESC 8)
                b'u' if params.is_empty() => {
                    out.extend_from_slice(b"\x1b8");
                    return;
                }
                // DSR (CSI 6 n) -> Device Status Report (cursor position)
                b'n' if params == b"6" => {
                    flush_out(out, actions);
                    actions.push(NormAction::QueryCursorPosition);
                    return;
                }
                // DA1 (CSI c / CSI 0 c) -> Primary Device Attributes
                b'c' if params.is_empty() || params == b"0" => {
                    flush_out(out, actions);
                    actions.push(NormAction::QueryDeviceAttributes);
                    return;
                }
                // SGR with ISO colon subparameters (e.g. 38:2::r:g:b -> 38;2;r;g;b)
                b'm' if params.contains(&b':') => {
                    let converted = normalize_colon_sgr(params);
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(&converted);
                    out.push(b'm');
                    return;
                }
                _ => {}
            }
        }

        // Pass all other CSI sequences through untouched to vt100
        out.extend_from_slice(b"\x1b[");
        out.extend_from_slice(params);
        out.push(final_byte);
    }
}

/// Maps a VT100 DEC Special Graphics (Alternate Character Set, `ESC ( 0` / `ESC ) 0`)
/// byte in `0x5F..=0x7E` to its corresponding Unicode symbol/box-drawing character.
///
/// Used by `ncurses` applications such as `iftop`, `raspi-config`, `alsamixer`, and `mc`.
fn dec_special_graphics(b: u8) -> Option<char> {
    let ch = match b {
        0x5F => ' ', // blank
        0x60 => '◆', // diamond
        0x61 => '▒', // checkerboard
        0x62 => '␉', // HT
        0x63 => '␌', // FF
        0x64 => '␍', // CR
        0x65 => '␊', // LF
        0x66 => '°', // degree
        0x67 => '±', // plus/minus
        0x68 => '␤', // NL
        0x69 => '␋', // VT
        0x6A => '┘', // lower-right corner
        0x6B => '┐', // upper-right corner
        0x6C => '┌', // upper-left corner
        0x6D => '└', // lower-left corner
        0x6E => '┼', // crossing lines
        0x6F => '⎺', // scan line 1
        0x70 => '⎻', // scan line 3
        0x71 => '─', // horizontal line
        0x72 => '⎼', // scan line 7
        0x73 => '⎽', // scan line 9
        0x74 => '├', // left tee
        0x75 => '┤', // right tee
        0x76 => '┴', // bottom tee
        0x77 => '┬', // top tee
        0x78 => '│', // vertical line
        0x79 => '≤', // less-than-or-equal
        0x7A => '≥', // greater-than-or-equal
        0x7B => 'π', // pi
        0x7C => '≠', // not-equal
        0x7D => '£', // UK pound
        0x7E => '·', // bullet / middle dot
        _ => return None,
    };
    Some(ch)
}

/// Parses the first semicolon-delimited numeric CSI parameter, returning `default`
/// when the parameter is omitted, non-numeric, or `0` (per ECMA-48 default-parameter rules).
fn parse_first_param(params: &[u8], default: usize) -> usize {
    if params.is_empty() {
        return default;
    }
    let s = std::str::from_utf8(params).unwrap_or("");
    let first = s.split(';').next().unwrap_or("");
    match first.parse::<usize>() {
        Ok(0) | Err(_) => default,
        Ok(n) => n,
    }
}

/// Formats an XTerm `OSC 10` / `OSC 11` 16-bit-per-channel color response
/// (`\x1b]<code>;rgb:rrrr/gggg/bbbb<term>`) matching the terminator sent by the remote app.
fn format_osc_color_reply(code: u8, color: Color32, term: OscTerminator) -> Vec<u8> {
    let [r, g, b, _] = color.to_array();
    let mut reply = format!("\x1b]{code};rgb:{r:02x}{r:02x}/{g:02x}{g:02x}/{b:02x}{b:02x}")
        .into_bytes();
    reply.extend_from_slice(term.as_bytes());
    reply
}

/// Converts ITU T.416 / ISO-8613-6 colon-delimited SGR color subparameters
/// (such as `38:2::r:g:b` or `48:5:idx`) into semicolon-delimited XTerm form
/// (`38;2;r;g;b` / `48;5;idx`) understood by `vt100` 0.15.
fn normalize_colon_sgr(params: &[u8]) -> Vec<u8> {
    let s = std::str::from_utf8(params).unwrap_or("");
    let mut parts: Vec<String> = Vec::new();
    for seg in s.split(';') {
        if seg.contains(':') {
            let sub: Vec<&str> = seg.split(':').collect();
            if (sub.first() == Some(&"38") || sub.first() == Some(&"48"))
                && sub.get(1) == Some(&"2")
            {
                // Support both 38:2:r:g:b and 38:2:colorspace:r:g:b
                let (r, g, b) = if sub.len() >= 6 {
                    (sub[3], sub[4], sub[5])
                } else if sub.len() >= 5 {
                    (sub[2], sub[3], sub[4])
                } else {
                    ("0", "0", "0")
                };
                parts.push(format!("{};2;{r};{g};{b}", sub[0]));
            } else if (sub.first() == Some(&"38") || sub.first() == Some(&"48"))
                && sub.get(1) == Some(&"5")
                && let Some(idx) = sub.get(2)
            {
                parts.push(format!("{};5;{idx}", sub[0]));
            } else if let Some(first) = sub.first() {
                parts.push((*first).to_string());
            }
        } else {
            parts.push(seg.to_string());
        }
    }
    parts.join(";").into_bytes()
}

/// Interactive pure-Rust VT100/ANSI/256-color/TrueColor terminal emulator widget backed by `vt100::Parser`
/// plus `AnsiNormalizer` (HVP/REP/CNL/CPL/SCOSC/DSR/DA1), full XTerm/SGR/UTF-8 mouse reporting,
/// and pixel-perfect Braille/Block/Box rendering.
pub struct TerminalEmulatorWidget {
    /// Underlying VT100/ANSI screen state and scrollback ring buffer.
    parser: vt100::Parser,
    /// Streaming preprocessor bridging modern CSI sequences to `vt100` 0.15.
    normalizer: AnsiNormalizer,
    /// Current viewport width in character cells (clamped to `>= 20`).
    cols: u16,
    /// Current viewport height in character cells (clamped to `>= 5`).
    rows: u16,
    /// Maximum scrollback history lines retained by `parser`.
    scrollback_limit: usize,
    /// Current upward scrollback offset in lines (`0` = live bottom view).
    scroll_offset: usize,
    /// Selection anchor in visible `(row, col)` coordinates.
    selection_start: Option<(u16, u16)>,
    /// Selection active endpoint in visible `(row, col)` coordinates.
    selection_end: Option<(u16, u16)>,
    /// Whether the user is actively dragging a primary-button selection.
    is_selecting: bool,
    /// Active XTerm button code (`0` = Left, `1` = Middle, `2` = Right) currently held
    /// while forwarding mouse events to a remote TUI application.
    mouse_pressed_button: Option<u8>,
    /// Last `(row, col)` reported to the remote TUI during motion tracking so sub-cell
    /// pointer jitter does not flood the SSH channel.
    last_mouse_cell: Option<(u16, u16)>,
    /// Fractional vertical scroll accumulator (in logical pixels) for wheel/trackpad ticks.
    scroll_accum_y: f32,
    /// Fractional horizontal scroll accumulator (in logical pixels) for wheel/trackpad ticks.
    scroll_accum_x: f32,
    /// Active terminal theme foreground color reported in response to `OSC 10 ; ?`.
    palette_fg: Color32,
    /// Active terminal theme background color reported in response to `OSC 11 ; ?`.
    palette_bg: Color32,
}

impl TerminalEmulatorWidget {
    /// Creates a new terminal emulator sized to at least `20x5` cells with the
    /// requested `scrollback_limit`.
    pub fn new(cols: u16, rows: u16, scrollback_limit: usize) -> Self {
        let safe_cols = cols.max(20);
        let safe_rows = rows.max(5);
        let default_palette = TerminalPalette::by_name("Frost Dark");
        Self {
            parser: vt100::Parser::new(safe_rows, safe_cols, scrollback_limit),
            normalizer: AnsiNormalizer::new(),
            cols: safe_cols,
            rows: safe_rows,
            scrollback_limit,
            scroll_offset: 0,
            selection_start: None,
            selection_end: None,
            is_selecting: false,
            mouse_pressed_button: None,
            last_mouse_cell: None,
            scroll_accum_y: 0.0,
            scroll_accum_x: 0.0,
            palette_fg: default_palette.foreground,
            palette_bg: default_palette.background,
        }
    }

    /// Updates the foreground and background colors reported to remote apps querying
    /// `OSC 10 ; ?` / `OSC 11 ; ?` (so Vim/Neovim automatically detect dark vs. light themes).
    pub fn set_palette_colors(&mut self, fg: Color32, bg: Color32) {
        self.palette_fg = fg;
        self.palette_bg = bg;
    }

    /// Returns the current terminal width in character columns.
    pub fn cols(&self) -> u16 {
        self.cols
    }

    /// Returns the current terminal height in character rows.
    pub fn rows(&self) -> u16 {
        self.rows
    }

    /// Returns `true` when the remote application has enabled any XTerm mouse tracking mode
    /// (`?9h`, `?1000h`, `?1002h`, or `?1003h`).
    pub fn is_mouse_reporting(&self) -> bool {
        self.parser.screen().mouse_protocol_mode() != MouseProtocolMode::None
    }

    /// Encodes clipboard text for transmission to the remote PTY, wrapping it in
    /// bracketed paste delimiters (`\x1b[200~`…`\x1b[201~`) when DEC mode `?2004h` is active.
    pub fn format_paste(&self, text: &str) -> Vec<u8> {
        if self.parser.screen().bracketed_paste() {
            let mut out = Vec::with_capacity(text.len() + 12);
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
            out
        } else {
            text.as_bytes().to_vec()
        }
    }

    /// Feeds raw bytes received from the remote SSH PTY into the normalizer + VT100 parser.
    ///
    /// Returns any terminal query responses (such as `DSR` cursor position `\x1b[r;cR` or
    /// `DA1` primary device attributes `\x1b[?62;22c`) that the caller must write back to
    /// the remote SSH channel.
    pub fn process_bytes(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        let mut replies = Vec::new();
        for action in self.normalizer.feed(bytes) {
            match action {
                NormAction::Emit(chunk) => {
                    self.parser.process(&chunk);
                }
                NormAction::QueryCursorPosition => {
                    // VT100 DSR cursor coordinates are 1-based (`row+1;col+1`).
                    let (r, c) = self.parser.screen().cursor_position();
                    replies.extend_from_slice(format!("\x1b[{};{}R", r + 1, c + 1).as_bytes());
                }
                NormAction::QueryDeviceAttributes => {
                    // Advertise a VT220-class terminal (`62`) with ANSI color (`22`).
                    replies.extend_from_slice(b"\x1b[?62;22c");
                }
                NormAction::QuerySecondaryDeviceAttributes => {
                    // Advertise XTerm-compatible secondary attributes (patch 380) so Vim/Neovim
                    // query `OSC 10`/`11` for dark/light theme auto-detection.
                    replies.extend_from_slice(b"\x1b[>41;380;0c");
                }
                NormAction::QueryForegroundColor(term) => {
                    replies.extend_from_slice(&format_osc_color_reply(10, self.palette_fg, term));
                }
                NormAction::QueryBackgroundColor(term) => {
                    replies.extend_from_slice(&format_osc_color_reply(11, self.palette_bg, term));
                }
            }
        }
        if self.scroll_offset == 0 {
            self.parser.set_scrollback(0);
        }
        replies
    }

    /// Clears the visible screen, scrollback buffer, normalizer state, and any active selection.
    pub fn clear(&mut self) {
        self.parser = vt100::Parser::new(self.rows, self.cols, self.scrollback_limit);
        self.normalizer.reset();
        self.scroll_offset = 0;
        self.mouse_pressed_button = None;
        self.last_mouse_cell = None;
        self.scroll_accum_y = 0.0;
        self.scroll_accum_x = 0.0;
        self.clear_selection();
    }

    /// Clears the active mouse text selection, if any.
    pub fn clear_selection(&mut self) {
        self.selection_start = None;
        self.selection_end = None;
        self.is_selecting = false;
    }

    /// Selects the contiguous word (or whitespace run) containing cell `(row, col)`.
    ///
    /// Triggered by double-clicking in local selection mode.
    fn select_word_at(&mut self, row: u16, col: u16) {
        let screen = self.parser.screen();
        let cell_char = |c: u16| -> char {
            screen
                .cell(row, c)
                .and_then(|cell| cell.contents().chars().next())
                .unwrap_or(' ')
        };

        let anchor = cell_char(col);
        let target_is_word = is_word_char(anchor);

        let mut start_col = col;
        while start_col > 0 && is_word_char(cell_char(start_col - 1)) == target_is_word {
            start_col -= 1;
        }

        let max_col = self.cols.saturating_sub(1);
        let mut end_col = col;
        while end_col < max_col && is_word_char(cell_char(end_col + 1)) == target_is_word {
            end_col += 1;
        }

        self.selection_start = Some((row, start_col));
        self.selection_end = Some((row, end_col));
        self.is_selecting = false;
    }

    /// Selects the entire visible line at `row` (up to the last non-empty column).
    ///
    /// Triggered by triple-clicking in local selection mode.
    fn select_line_at(&mut self, row: u16) {
        let screen = self.parser.screen();
        let mut last_non_empty = 0u16;
        for c in 0..self.cols {
            if let Some(cell) = screen.cell(row, c) {
                let s = cell.contents();
                if !s.is_empty() && s != " " {
                    last_non_empty = c;
                }
            }
        }
        self.selection_start = Some((row, 0));
        self.selection_end = Some((row, last_non_empty));
        self.is_selecting = false;
    }

    /// Extracts the currently selected text from the visible screen grid, trimming
    /// trailing whitespace on each line and skipping wide-character continuation cells.
    pub fn selected_text(&self) -> Option<String> {
        let (start, end) = self.normalized_selection()?;
        let screen = self.parser.screen();
        let mut out = String::new();
        for row in start.0..=end.0 {
            let col_start = if row == start.0 { start.1 } else { 0 };
            let col_end = if row == end.0 {
                end.1.min(self.cols.saturating_sub(1))
            } else {
                self.cols.saturating_sub(1)
            };
            let mut line = String::new();
            for col in col_start..=col_end {
                if let Some(cell) = screen.cell(row, col) {
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let c = cell.contents();
                    if c.is_empty() {
                        line.push(' ');
                    } else {
                        line.push_str(&c);
                    }
                }
            }
            out.push_str(line.trim_end());
            if row != end.0 {
                out.push('\n');
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    /// Orders selection endpoints so `start <= end` in row-major `(row, col)` order,
    /// returning `None` when no non-empty drag selection exists.
    fn normalized_selection(&self) -> Option<((u16, u16), (u16, u16))> {
        let a = self.selection_start?;
        let b = self.selection_end?;
        if a == b {
            return None;
        }
        if a <= b { Some((a, b)) } else { Some((b, a)) }
    }

    /// Returns `true` if cell `(row, col)` lies within the normalized linear selection span.
    fn is_cell_selected(&self, row: u16, col: u16) -> bool {
        let Some((start, end)) = self.normalized_selection() else {
            return false;
        };
        let pos = (row, col);
        pos >= start && pos <= end
    }

    /// Renders the terminal canvas and captures keyboard, mouse selection, scroll, and resize events.
    ///
    /// Pass `allow_input = false` while any blocking modal dialog is open so keystrokes
    /// are not captured and forwarded to the remote shell behind the modal.
    #[allow(clippy::too_many_arguments)]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        palette: &TerminalPalette,
        font_size: f32,
        cursor_style: TerminalCursorStyle,
        cursor_blink: bool,
        enable_truecolor: bool,
        allow_input: bool,
    ) -> TerminalWidgetOutput {
        let mut out = TerminalWidgetOutput::default();
        self.palette_fg = palette.foreground;
        self.palette_bg = palette.background;

        let available = ui.available_size();
        let size = Vec2::new(available.x.max(200.0), available.y.max(120.0));
        let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());

        let font_id = FontId::monospace(font_size);
        let ppp = ui.ctx().pixels_per_point().max(1.0);
        let (cell_w, cell_h) = ui.fonts(|f| {
            let raw_w = f.glyph_width(&font_id, 'M').max(font_size * 0.5);
            let raw_h = f.row_height(&font_id).max(font_size * 1.1);
            // Snap cell dimensions to exact physical pixels so every column and row has identical
            // pixel width/height (eliminates Moiré banding in Braille graphs and meter bars).
            let w = (raw_w * ppp).round().max(2.0) / ppp;
            let h = (raw_h * ppp).round().max(4.0) / ppp;
            (w, h)
        });

        let pad_x = 8.0;
        let pad_y = 6.0;
        let raw_inner = rect.shrink2(Vec2::new(pad_x, pad_y));
        let inner = Rect::from_min_max(
            Pos2::new(
                (raw_inner.left() * ppp).round() / ppp,
                (raw_inner.top() * ppp).round() / ppp,
            ),
            raw_inner.max,
        );

        let new_cols = ((inner.width() / cell_w).floor() as u16).max(20);
        let new_rows = ((inner.height() / cell_h).floor() as u16).max(5);

        if new_cols != self.cols || new_rows != self.rows {
            self.cols = new_cols;
            self.rows = new_rows;
            self.parser.set_size(new_rows, new_cols);
            self.clear_selection();
            out.resized = Some((new_cols, new_rows));
        }

        // Focus handling: while the terminal page is active and no modal dialog is open,
        // keep keyboard focus locked to the terminal canvas so Arrow keys, Tab, and Escape
        // are delivered to the remote shell instead of cycling egui widget focus across the
        // toolbar and sidebar.
        let focus_filter = egui::EventFilter {
            tab: true,
            horizontal_arrows: true,
            vertical_arrows: true,
            escape: true,
        };
        if allow_input {
            if !response.has_focus() {
                response.request_focus();
            }
            ui.memory_mut(|m| m.set_focus_lock_filter(response.id, focus_filter));
            // `egui::Memory::set_focus_lock_filter` only latches once `had_focus_last_frame`
            // is true; schedule one immediate follow-up frame right after gaining focus so
            // the filter is armed before the user presses their first arrow/Tab/Escape key.
            if !ui.memory(|m| m.had_focus_last_frame(response.id)) {
                ui.ctx().request_repaint();
            }
        } else if response.has_focus() {
            response.surrender_focus();
        }
        let has_focus = allow_input && response.has_focus();

        let max_col = i32::from(self.cols.saturating_sub(1));
        let max_row = i32::from(self.rows.saturating_sub(1));
        let pos_to_cell = |pos: Pos2| -> (u16, u16) {
            let col = (((pos.x - inner.left()) / cell_w).floor() as i32).clamp(0, max_col) as u16;
            let row = (((pos.y - inner.top()) / cell_h).floor() as i32).clamp(0, max_row) as u16;
            (row, col)
        };

        let (mouse_mode, mouse_encoding, alt_screen, app_cursor) = {
            let screen = self.parser.screen();
            (
                screen.mouse_protocol_mode(),
                screen.mouse_protocol_encoding(),
                screen.alternate_screen(),
                screen.application_cursor(),
            )
        };

        // Reset latched remote button state whenever the remote TUI disables mouse tracking.
        if mouse_mode == MouseProtocolMode::None {
            self.mouse_pressed_button = None;
            self.last_mouse_cell = None;
        }

        let current_mods = ui.input(|i| i.modifiers);
        // Holding Shift temporarily bypasses remote mouse tracking (standard xterm / Windows
        // Terminal convention) so the user can still select, copy, and paste inside mouse TUIs.
        let forward_mouse =
            allow_input && mouse_mode != MouseProtocolMode::None && !current_mods.shift;

        // Show an arrow cursor when remote mouse tracking is active, or an I-beam cursor
        // during local text selection (including Shift-bypass inside mouse apps).
        if response.hovered() {
            ui.ctx().set_cursor_icon(if forward_mouse {
                CursorIcon::Default
            } else {
                CursorIcon::Text
            });
        }

        let events = ui.input(|i| i.events.clone());

        // --- Mouse Wheel Handling (Zoom / Remote Mouse Wheel / Alternate Scroll / Scrollback) ---
        if response.hovered() {
            let raw_scroll = ui.input(|i| i.raw_scroll_delta);
            if current_mods.ctrl && raw_scroll.y.abs() > 0.1 {
                // Ctrl + Mouse Wheel zooms terminal font size in/out.
                out.font_size_delta += if raw_scroll.y > 0.0 { 1 } else { -1 };
                self.scroll_accum_y = 0.0;
            } else {
                // Accumulate vertical scroll delta; reset residual when scroll direction flips.
                if raw_scroll.y != 0.0 {
                    if self.scroll_accum_y.signum() != raw_scroll.y.signum()
                        && self.scroll_accum_y != 0.0
                    {
                        self.scroll_accum_y = 0.0;
                    }
                    self.scroll_accum_y += raw_scroll.y;
                }
                if raw_scroll.x != 0.0 {
                    if self.scroll_accum_x.signum() != raw_scroll.x.signum()
                        && self.scroll_accum_x != 0.0
                    {
                        self.scroll_accum_x = 0.0;
                    }
                    self.scroll_accum_x += raw_scroll.x;
                }

                if forward_mouse {
                    // Forward wheel ticks to the remote TUI as XTerm wheel buttons (64..=67).
                    let wheel_step = 32.0_f32;
                    let cell = ui
                        .input(|i| i.pointer.hover_pos())
                        .map(pos_to_cell)
                        .unwrap_or((0, 0));

                    let ticks_y = (self.scroll_accum_y / wheel_step).trunc() as i32;
                    if ticks_y != 0 {
                        self.scroll_accum_y -= ticks_y as f32 * wheel_step;
                        let wheel_btn = if ticks_y > 0 { 64 } else { 65 };
                        let count = ticks_y.unsigned_abs().min(8);
                        for _ in 0..count {
                            if let Some(seq) = encode_mouse_event(
                                mouse_mode,
                                mouse_encoding,
                                MouseAction::Wheel(wheel_btn),
                                cell.0,
                                cell.1,
                                current_mods,
                            ) {
                                out.input_bytes.extend_from_slice(&seq);
                            }
                        }
                    }

                    let ticks_x = (self.scroll_accum_x / wheel_step).trunc() as i32;
                    if ticks_x != 0 {
                        self.scroll_accum_x -= ticks_x as f32 * wheel_step;
                        let wheel_btn = if ticks_x > 0 { 66 } else { 67 };
                        let count = ticks_x.unsigned_abs().min(8);
                        for _ in 0..count {
                            if let Some(seq) = encode_mouse_event(
                                mouse_mode,
                                mouse_encoding,
                                MouseAction::Wheel(wheel_btn),
                                cell.0,
                                cell.1,
                                current_mods,
                            ) {
                                out.input_bytes.extend_from_slice(&seq);
                            }
                        }
                    }
                } else if alt_screen && allow_input {
                    // Alternate Scroll Mode: inside full-screen pagers (`less`, `man`, `git log`)
                    // that don't enable XTerm mouse reporting, translate wheel notches into Up/Down.
                    let alt_step = 32.0_f32;
                    let ticks_y = (self.scroll_accum_y / alt_step).trunc() as i32;
                    if ticks_y != 0 {
                        self.scroll_accum_y -= ticks_y as f32 * alt_step;
                        let arrow = if ticks_y > 0 {
                            if app_cursor { b"\x1bOA" } else { b"\x1b[A" }
                        } else if app_cursor {
                            b"\x1bOB"
                        } else {
                            b"\x1b[B"
                        };
                        let count = ticks_y.unsigned_abs().min(6);
                        for _ in 0..count {
                            out.input_bytes.extend_from_slice(arrow);
                        }
                    }
                } else {
                    // Normal screen: scroll local scrollback history.
                    let line_step = cell_h.max(14.0);
                    let delta_lines = (self.scroll_accum_y / line_step).trunc() as isize;
                    if delta_lines != 0 {
                        self.scroll_accum_y -= delta_lines as f32 * line_step;
                        let next = if delta_lines > 0 {
                            self.scroll_offset
                                .saturating_add(delta_lines as usize)
                                .min(self.scrollback_limit)
                        } else {
                            self.scroll_offset.saturating_sub((-delta_lines) as usize)
                        };
                        self.parser.set_scrollback(next);
                        self.scroll_offset = self.parser.screen().scrollback();
                    }
                }
            }
        }

        // --- Mouse Button & Motion Handling ---
        if forward_mouse || self.mouse_pressed_button.is_some() {
            // Remote TUI mouse reporting path (`?9h`, `?1000h`, `?1002h`, `?1003h`).
            let mut handled_motion = false;
            for ev in &events {
                match *ev {
                    Event::PointerButton {
                        pos,
                        button,
                        pressed,
                        modifiers,
                    } => {
                        let Some(btn_code) = pointer_button_to_xterm(button) else {
                            continue;
                        };
                        if pressed {
                            if forward_mouse && rect.contains(pos) {
                                response.request_focus();
                                self.clear_selection();
                                let cell = pos_to_cell(pos);
                                self.mouse_pressed_button = Some(btn_code);
                                self.last_mouse_cell = Some(cell);
                                if let Some(seq) = encode_mouse_event(
                                    mouse_mode,
                                    mouse_encoding,
                                    MouseAction::Press(btn_code),
                                    cell.0,
                                    cell.1,
                                    modifiers,
                                ) {
                                    out.input_bytes.extend_from_slice(&seq);
                                }
                            }
                        } else if self.mouse_pressed_button == Some(btn_code) {
                            // Always deliver the matching release even if the pointer left `rect`
                            // or Shift was pressed mid-drag, so the remote app never gets stuck.
                            self.mouse_pressed_button = None;
                            let cell = pos_to_cell(pos);
                            self.last_mouse_cell = Some(cell);
                            if let Some(seq) = encode_mouse_event(
                                mouse_mode,
                                mouse_encoding,
                                MouseAction::Release(btn_code),
                                cell.0,
                                cell.1,
                                modifiers,
                            ) {
                                out.input_bytes.extend_from_slice(&seq);
                            }
                        }
                    }
                    Event::PointerMoved(pos) if forward_mouse => {
                        let should_report = match mouse_mode {
                            MouseProtocolMode::AnyMotion => rect.contains(pos),
                            MouseProtocolMode::ButtonMotion => {
                                self.mouse_pressed_button.is_some()
                            }
                            _ => false,
                        };
                        if should_report {
                            let cell = pos_to_cell(pos);
                            if self.last_mouse_cell != Some(cell) {
                                self.last_mouse_cell = Some(cell);
                                handled_motion = true;
                                if let Some(seq) = encode_mouse_event(
                                    mouse_mode,
                                    mouse_encoding,
                                    MouseAction::Motion(self.mouse_pressed_button),
                                    cell.0,
                                    cell.1,
                                    current_mods,
                                ) {
                                    out.input_bytes.extend_from_slice(&seq);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Fallback hover check in case pointer moved into the widget without emitting PointerMoved.
            if !handled_motion
                && forward_mouse
                && mouse_mode == MouseProtocolMode::AnyMotion
                && let Some(pos) = ui.input(|i| i.pointer.hover_pos())
                && rect.contains(pos)
            {
                let cell = pos_to_cell(pos);
                if self.last_mouse_cell != Some(cell) {
                    self.last_mouse_cell = Some(cell);
                    if let Some(seq) = encode_mouse_event(
                        mouse_mode,
                        mouse_encoding,
                        MouseAction::Motion(self.mouse_pressed_button),
                        cell.0,
                        cell.1,
                        current_mods,
                    ) {
                        out.input_bytes.extend_from_slice(&seq);
                    }
                }
            }
        } else {
            // Local mouse interaction path: drag-select, double-click word, triple-click line,
            // middle-click paste, and right-click copy/paste.
            if response.triple_clicked_by(PointerButton::Primary)
                && let Some(pos) = response.interact_pointer_pos()
            {
                let (row, _) = pos_to_cell(pos);
                self.select_line_at(row);
            } else if response.double_clicked_by(PointerButton::Primary)
                && let Some(pos) = response.interact_pointer_pos()
            {
                let (row, col) = pos_to_cell(pos);
                self.select_word_at(row, col);
            } else if response.drag_started_by(PointerButton::Primary)
                && let Some(pos) = response.interact_pointer_pos()
            {
                let cell = pos_to_cell(pos);
                self.selection_start = Some(cell);
                self.selection_end = Some(cell);
                self.is_selecting = true;
            } else if self.is_selecting && response.dragged_by(PointerButton::Primary) {
                if let Some(pos) = response.interact_pointer_pos() {
                    self.selection_end = Some(pos_to_cell(pos));
                }
            } else if response.drag_stopped_by(PointerButton::Primary) {
                self.is_selecting = false;
            } else if response.clicked_by(PointerButton::Primary) {
                self.clear_selection();
            }

            // Middle-click pastes from clipboard (classic Unix/Windows Terminal behavior).
            if response.clicked_by(PointerButton::Middle) {
                out.request_paste = true;
            }

            // Right-click copies selection if present, otherwise pastes from clipboard.
            if response.clicked_by(PointerButton::Secondary) {
                if let Some(text) = self.selected_text() {
                    out.copy_text = Some(text);
                    self.clear_selection();
                } else {
                    out.request_paste = true;
                }
            }
        }

        // Keyboard input capture when focused and no modal/text input holds focus
        if allow_input && has_focus {
            let insert_down = ui.input(|i| i.key_down(Key::Insert));
            for ev in events {
                match ev {
                    Event::Copy => {
                        // `egui-winit` intercepts both `Ctrl+C` and `Ctrl+Shift+C` (plus
                        // `Ctrl+Insert` / `Key::Copy`) as `Event::Copy` and suppresses `Event::Key`.
                        // Follow Linux terminal semantics: plain `Ctrl+C` always sends `0x03`
                        // (SIGINT), while `Ctrl+Shift+C` (or `Ctrl+Insert`) copies selected text.
                        let is_plain_ctrl_c = current_mods.ctrl
                            && !current_mods.shift
                            && !current_mods.alt
                            && !insert_down;
                        if is_plain_ctrl_c {
                            self.snap_to_bottom();
                            out.input_bytes.push(0x03);
                        } else if let Some(text) = self.selected_text() {
                            out.copy_text = Some(text);
                            self.clear_selection();
                        }
                    }
                    Event::Cut => {
                        // `egui-winit` intercepts `Ctrl+X` as `Event::Cut` and suppresses
                        // `Event::Key`; forward plain `Ctrl+X` as `0x18` (e.g., exiting `nano`).
                        if current_mods.ctrl && !current_mods.shift && !current_mods.alt {
                            self.snap_to_bottom();
                            out.input_bytes.push(0x18);
                        }
                    }
                    Event::Paste(text) => {
                        if !text.is_empty() {
                            self.snap_to_bottom();
                            out.input_bytes.extend_from_slice(&self.format_paste(&text));
                        }
                    }
                    Event::Text(text) => {
                        if !text.is_empty() {
                            self.snap_to_bottom();
                            out.input_bytes.extend_from_slice(text.as_bytes());
                        }
                    }
                    Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                        ..
                    } => {
                        if modifiers.ctrl && modifiers.shift && key == Key::C {
                            if let Some(text) = self.selected_text() {
                                out.copy_text = Some(text);
                                self.clear_selection();
                            }
                            continue;
                        }
                        if modifiers.ctrl && modifiers.shift && key == Key::V {
                            out.request_paste = true;
                            continue;
                        }
                        if modifiers.ctrl && (key == Key::Equals || key == Key::Plus) {
                            out.font_size_delta += 1;
                            continue;
                        }
                        if modifiers.ctrl && key == Key::Minus {
                            out.font_size_delta -= 1;
                            continue;
                        }

                        if let Some(seq) = encode_key(key, modifiers, app_cursor) {
                            self.snap_to_bottom();
                            out.input_bytes.extend_from_slice(&seq);
                        }
                    }
                    _ => {}
                }
            }
        }

        // --- Paint Terminal Grid ---
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 6.0, palette.background);
        painter.rect_stroke(
            rect,
            6.0,
            Stroke::new(
                1.0_f32,
                if has_focus {
                    palette.cursor.linear_multiply(0.55)
                } else {
                    Color32::from_gray(55)
                },
            ),
            egui::StrokeKind::Inside,
        );

        let screen = self.parser.screen();
        let (cursor_row, cursor_col) = screen.cursor_position();
        let hide_cursor = screen.hide_cursor() || self.scroll_offset > 0;

        for row in 0..self.rows {
            let y = inner.top() + f32::from(row) * cell_h;
            for col in 0..self.cols {
                let Some(cell) = screen.cell(row, col) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }

                let x = inner.left() + f32::from(col) * cell_w;
                let width_cells = if cell.is_wide() { 2.0 } else { 1.0 };
                let cell_rect =
                    Rect::from_min_size(Pos2::new(x, y), Vec2::new(cell_w * width_cells, cell_h));

                let mut fg = palette.resolve_color(cell.fgcolor(), true, enable_truecolor);
                let mut bg = palette.resolve_color(cell.bgcolor(), false, enable_truecolor);
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut bg);
                }

                if bg != palette.background {
                    painter.rect_filled(cell_rect, 0.0, bg);
                }

                if self.is_cell_selected(row, col) {
                    painter.rect_filled(cell_rect, 0.0, palette.selection_bg);
                }

                let text = cell.contents();
                if !text.is_empty() && text != " " {
                    let mut chars = text.chars();
                    let single_char = match (chars.next(), chars.next()) {
                        (Some(ch), None) => Some(ch),
                        _ => None,
                    };

                    // Render Braille patterns, Block elements, and Box-drawing chars
                    // as crisp pixel-snapped vector primitives so btop/htop/tmux look razor sharp.
                    let drawn_custom = single_char
                        .is_some_and(|ch| paint_special_glyph(&painter, cell_rect, ch, fg, ppp));

                    if !drawn_custom {
                        painter.text(
                            Pos2::new(x, y),
                            egui::Align2::LEFT_TOP,
                            text,
                            font_id.clone(),
                            fg,
                        );
                    }
                }

                if cell.underline() {
                    let uy = cell_rect.bottom() - 1.0;
                    painter.line_segment(
                        [Pos2::new(cell_rect.left(), uy), Pos2::new(cell_rect.right(), uy)],
                        Stroke::new(1.0_f32, fg),
                    );
                }
            }
        }

        // Paint cursor
        if !hide_cursor && cursor_row < self.rows && cursor_col < self.cols {
            let time = ui.input(|i| i.time);
            let blink_on = !cursor_blink || ((time * 1.8) as u64).is_multiple_of(2);
            if cursor_blink {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(500));
            }
            if blink_on {
                let cx = inner.left() + f32::from(cursor_col) * cell_w;
                let cy = inner.top() + f32::from(cursor_row) * cell_h;
                let cursor_rect = Rect::from_min_size(Pos2::new(cx, cy), Vec2::new(cell_w, cell_h));

                match cursor_style {
                    TerminalCursorStyle::Block => {
                        painter.rect_filled(cursor_rect, 0.0, palette.cursor);
                        if let Some(cell) = screen.cell(cursor_row, cursor_col) {
                            let ch = cell.contents();
                            if !ch.is_empty() && ch != " " {
                                painter.text(
                                    Pos2::new(cx, cy),
                                    egui::Align2::LEFT_TOP,
                                    ch,
                                    font_id.clone(),
                                    palette.cursor_accent,
                                );
                            }
                        }
                    }
                    TerminalCursorStyle::Bar => {
                        let bar = Rect::from_min_size(Pos2::new(cx, cy), Vec2::new(2.0, cell_h));
                        painter.rect_filled(bar, 0.0, palette.cursor);
                    }
                    TerminalCursorStyle::Underline => {
                        let ul = Rect::from_min_size(
                            Pos2::new(cx, cy + cell_h - 2.0),
                            Vec2::new(cell_w, 2.0),
                        );
                        painter.rect_filled(ul, 0.0, palette.cursor);
                    }
                }
            }
        }

        // Scrollback indicator pill if scrolled up
        if self.scroll_offset > 0 {
            let badge_pos = Pos2::new(rect.right() - 12.0, rect.top() + 10.0);
            painter.text(
                badge_pos,
                egui::Align2::RIGHT_TOP,
                format!("Scrollback: -{} lines", self.scroll_offset),
                FontId::proportional(11.0),
                palette.cursor,
            );
        }

        out
    }

    /// Returns the viewport to the live bottom row when the user types or pastes while scrolled up.
    fn snap_to_bottom(&mut self) {
        if self.scroll_offset > 0 {
            self.scroll_offset = 0;
            self.parser.set_scrollback(0);
        }
    }
}

/// Custom vector renderer for Braille (`U+2800..=U+28FF`), Block Elements (`U+2580..=U+259F`),
/// meter squares (`■`), and Box Drawing (`U+2500..=U+257F`) characters so TUI apps like `btop`,
/// `htop`, `iftop`, and `tmux` render pixel-aligned with zero missing glyphs, Moiré banding,
/// or cell-boundary gaps.
///
/// All coordinates are snapped to physical pixels using `ppp` (`pixels_per_point`).
/// Returns `true` if `ch` was painted via vector primitives, or `false` to fall back to
/// regular monospace font rendering.
fn paint_special_glyph(
    painter: &egui::Painter,
    rect: Rect,
    ch: char,
    fg: Color32,
    ppp: f32,
) -> bool {
    let cp = ch as u32;
    let ppp = ppp.max(1.0);
    let snap = |v: f32| (v * ppp).round() / ppp;

    // 1. Unicode Braille Patterns (U+2800..=U+28FF): 2x4 dot matrix
    // Compute dot geometry in physical pixels with a uniform 1-physical-pixel gutter (~78-82%
    // fill) so dense `btop` CPU/memory/network graphs render smoothly with zero Moiré banding.
    if (0x2800..=0x28FF).contains(&cp) {
        let bits = (cp - 0x2800) as u8;
        if bits == 0 {
            return true;
        }
        // Standard Braille bit positions:
        // bit 0: (0,0)  bit 3: (1,0)
        // bit 1: (0,1)  bit 4: (1,1)
        // bit 2: (0,2)  bit 5: (1,2)
        // bit 6: (0,3)  bit 7: (1,3)
        const DOT_MAP: [(u8, usize, usize); 8] = [
            (0, 0, 0),
            (1, 0, 1),
            (2, 0, 2),
            (3, 1, 0),
            (4, 1, 1),
            (5, 1, 2),
            (6, 0, 3),
            (7, 1, 3),
        ];

        let left_px = (rect.left() * ppp).round();
        let top_px = (rect.top() * ppp).round();
        let w_px = (rect.width() * ppp).round().max(2.0);
        let h_px = (rect.height() * ppp).round().max(4.0);
        let gap_px = (0.85 * ppp).round().max(1.0);

        // Partition the cell's exact physical pixel width/height into 2x4 edge-aligned sub-cells
        // so every inter-dot gutter is strictly `gap_px` both within a cell and across cell boundaries.
        for (bit, cx, cy) in DOT_MAP {
            if (bits & (1 << bit)) != 0 {
                let x0_px = left_px + (cx as f32 * w_px / 2.0).round();
                let x1_px = left_px + ((cx + 1) as f32 * w_px / 2.0).round();
                let y0_px = top_px + (cy as f32 * h_px / 4.0).round();
                let y1_px = top_px + ((cy + 1) as f32 * h_px / 4.0).round();
                let dot_w_px = (x1_px - x0_px - gap_px).max(1.0);
                let dot_h_px = (y1_px - y0_px - gap_px).max(1.0);
                // Only apply subtle corner rounding when dots are large enough not to blur.
                let dot_rounding = if dot_w_px >= 5.0 && dot_h_px >= 5.0 {
                    0.75 / ppp
                } else {
                    0.0
                };
                let dot_rect = Rect::from_min_size(
                    Pos2::new(x0_px / ppp, y0_px / ppp),
                    Vec2::new(dot_w_px / ppp, dot_h_px / ppp),
                );
                painter.rect_filled(dot_rect, dot_rounding, fg);
            }
        }
        return true;
    }

    // 2. Unicode Block Elements (U+2580..=U+259F)
    // Painted flush to pixel-snapped cell bounds so stacked bar charts, meters, and progress bars
    // join seamlessly without sub-pixel gaps between adjacent rows or columns.
    if (0x2580..=0x259F).contains(&cp) {
        let fill = |r: Rect, color: Color32| {
            painter.rect_filled(r, 0.0, color);
        };
        let mid_x = snap(rect.center().x);
        let mid_y = snap(rect.center().y);
        match ch {
            '▀' => fill(
                Rect::from_min_max(rect.min, Pos2::new(rect.right(), mid_y)),
                fg,
            ),
            '▄' => fill(
                Rect::from_min_max(Pos2::new(rect.left(), mid_y), rect.max),
                fg,
            ),
            '█' => fill(rect, fg),
            '▌' => fill(
                Rect::from_min_max(rect.min, Pos2::new(mid_x, rect.bottom())),
                fg,
            ),
            '▐' => fill(
                Rect::from_min_max(Pos2::new(mid_x, rect.top()), rect.max),
                fg,
            ),
            '▁'..='▇' => {
                // Lower fractional blocks: U+2581 (1/8) through U+2587 (7/8) anchored to bottom.
                let eighths = (cp - 0x2580) as f32;
                let top_y = snap(rect.bottom() - rect.height() * (eighths / 8.0));
                fill(
                    Rect::from_min_max(Pos2::new(rect.left(), top_y), rect.max),
                    fg,
                );
            }
            '▉'..='▏' => {
                // Left fractional blocks: U+2589 (7/8) down to U+258F (1/8) anchored to left.
                let eighths = (0x2590 - cp) as f32;
                let right_x = snap(rect.left() + rect.width() * (eighths / 8.0));
                fill(
                    Rect::from_min_max(rect.min, Pos2::new(right_x, rect.bottom())),
                    fg,
                );
            }
            '░' => fill(rect, fg.linear_multiply(0.25)),
            '▒' => fill(rect, fg.linear_multiply(0.5)),
            '▓' => fill(rect, fg.linear_multiply(0.75)),
            '▔' => {
                let bot_y = snap(rect.top() + (rect.height() / 8.0).max(1.0 / ppp));
                fill(
                    Rect::from_min_max(rect.min, Pos2::new(rect.right(), bot_y)),
                    fg,
                );
            }
            '▕' => {
                let left_x = snap(rect.right() - (rect.width() / 8.0).max(1.0 / ppp));
                fill(
                    Rect::from_min_max(Pos2::new(left_x, rect.top()), rect.max),
                    fg,
                );
            }
            _ => return false,
        }
        return true;
    }

    // 2b. Black square meter block used by `btop` (U+25A0) for CPU and disk bar meters.
    // Pixel-snapped so every block across a meter row has identical width and uniform spacing.
    if ch == '■' {
        let pad_x = (1.0 * ppp).round().max(1.0) / ppp;
        let pad_y = (rect.height() * 0.22 * ppp).round().max(2.0) / ppp;
        let x0 = snap(rect.left() + pad_x);
        let x1 = snap(rect.right() - pad_x).max(x0 + 1.0 / ppp);
        let y0 = snap(rect.top() + pad_y);
        let y1 = snap(rect.bottom() - pad_y).max(y0 + 1.0 / ppp);
        painter.rect_filled(Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x1, y1)), 0.75, fg);
        return true;
    }

    // 3. Box Drawing lines, solid 90° joins, and smooth rounded corners (U+2500..=U+257F)
    // Straight segments are painted as exact pixel-aligned rectangles so 1px borders are
    // razor-sharp with solid corner pixels; rounded corners (`╭ ╮ ╰ ╯`) use smooth arcs.
    if (0x2500..=0x257F).contains(&cp) {
        let thin_px = (1.0 * ppp).round().max(1.0);
        let thick_px = (2.0 * ppp).round().max(2.0);
        let thin = thin_px / ppp;
        let thick = thick_px / ppp;

        let cx_min = ((rect.center().x * ppp - thin_px * 0.5).floor()) / ppp;
        let cx_max = cx_min + thin;
        let cy_min = ((rect.center().y * ppp - thin_px * 0.5).floor()) / ppp;
        let cy_max = cy_min + thin;
        let cx = (cx_min + cx_max) * 0.5;
        let cy = (cy_min + cy_max) * 0.5;

        let h_bar = |x0: f32, x1: f32, w: f32| {
            let y0 = ((rect.center().y * ppp - w * ppp * 0.5).floor()) / ppp;
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x1, y0 + w)),
                0.0,
                fg,
            );
        };
        let v_bar = |y0: f32, y1: f32, w: f32| {
            let x0 = ((rect.center().x * ppp - w * ppp * 0.5).floor()) / ppp;
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x0 + w, y1)),
                0.0,
                fg,
            );
        };

        // Paints a smooth quarter-circle rounded corner joining straight cell-edge stubs cleanly.
        let rounded_corner = |from_p: Pos2, to_p: Pos2, arc_center: Pos2, r: f32, a0: f32, a1: f32| {
            const STEPS: usize = 6;
            let mut pts = Vec::with_capacity(STEPS + 3);
            pts.push(from_p);
            for i in 0..=STEPS {
                let t = i as f32 / STEPS as f32;
                let a = a0 + (a1 - a0) * t;
                pts.push(Pos2::new(
                    arc_center.x + r * a.cos(),
                    arc_center.y + r * a.sin(),
                ));
            }
            pts.push(to_p);
            painter.add(egui::Shape::line(pts, Stroke::new(thin, fg)));
        };

        let r = (rect.right() - cx)
            .min(cx - rect.left())
            .min(rect.bottom() - cy)
            .min(cy - rect.top())
            .max(1.0 / ppp);
        let pi = std::f32::consts::PI;
        let frac_pi_2 = std::f32::consts::FRAC_PI_2;

        match ch {
            '─' => h_bar(rect.left(), rect.right(), thin),
            '━' => h_bar(rect.left(), rect.right(), thick),
            '│' => v_bar(rect.top(), rect.bottom(), thin),
            '┃' => v_bar(rect.top(), rect.bottom(), thick),
            '┌' => {
                h_bar(cx_min, rect.right(), thin);
                v_bar(cy_min, rect.bottom(), thin);
            }
            '┐' => {
                h_bar(rect.left(), cx_max, thin);
                v_bar(cy_min, rect.bottom(), thin);
            }
            '└' => {
                h_bar(cx_min, rect.right(), thin);
                v_bar(rect.top(), cy_max, thin);
            }
            '┘' => {
                h_bar(rect.left(), cx_max, thin);
                v_bar(rect.top(), cy_max, thin);
            }
            '╭' => rounded_corner(
                Pos2::new(cx, rect.bottom()),
                Pos2::new(rect.right(), cy),
                Pos2::new(cx + r, cy + r),
                r,
                pi,
                pi + frac_pi_2,
            ),
            '╮' => rounded_corner(
                Pos2::new(rect.left(), cy),
                Pos2::new(cx, rect.bottom()),
                Pos2::new(cx - r, cy + r),
                r,
                pi + frac_pi_2,
                2.0 * pi,
            ),
            '╰' => rounded_corner(
                Pos2::new(cx, rect.top()),
                Pos2::new(rect.right(), cy),
                Pos2::new(cx + r, cy - r),
                r,
                pi,
                frac_pi_2,
            ),
            '╯' => rounded_corner(
                Pos2::new(rect.left(), cy),
                Pos2::new(cx, rect.top()),
                Pos2::new(cx - r, cy - r),
                r,
                frac_pi_2,
                0.0,
            ),
            '├' => {
                v_bar(rect.top(), rect.bottom(), thin);
                h_bar(cx_min, rect.right(), thin);
            }
            '┤' => {
                v_bar(rect.top(), rect.bottom(), thin);
                h_bar(rect.left(), cx_max, thin);
            }
            '┬' => {
                h_bar(rect.left(), rect.right(), thin);
                v_bar(cy_min, rect.bottom(), thin);
            }
            '┴' => {
                h_bar(rect.left(), rect.right(), thin);
                v_bar(rect.top(), cy_max, thin);
            }
            '┼' => {
                h_bar(rect.left(), rect.right(), thin);
                v_bar(rect.top(), rect.bottom(), thin);
            }
            '╴' => h_bar(rect.left(), cx_max, thin),
            '╵' => v_bar(rect.top(), cy_max, thin),
            '╶' => h_bar(cx_min, rect.right(), thin),
            '╷' => v_bar(cy_min, rect.bottom(), thin),
            '╸' => h_bar(rect.left(), cx_max, thick),
            '╹' => v_bar(rect.top(), cy_max, thick),
            '╺' => h_bar(cx_min, rect.right(), thick),
            '╻' => v_bar(cy_min, rect.bottom(), thick),
            '═' => {
                let d = (1.5 * ppp).round().max(1.5) / ppp;
                painter.rect_filled(
                    Rect::from_min_max(Pos2::new(rect.left(), cy_min - d), Pos2::new(rect.right(), cy_max - d)),
                    0.0,
                    fg,
                );
                painter.rect_filled(
                    Rect::from_min_max(Pos2::new(rect.left(), cy_min + d), Pos2::new(rect.right(), cy_max + d)),
                    0.0,
                    fg,
                );
            }
            '║' => {
                let d = (1.5 * ppp).round().max(1.5) / ppp;
                painter.rect_filled(
                    Rect::from_min_max(Pos2::new(cx_min - d, rect.top()), Pos2::new(cx_max - d, rect.bottom())),
                    0.0,
                    fg,
                );
                painter.rect_filled(
                    Rect::from_min_max(Pos2::new(cx_min + d, rect.top()), Pos2::new(cx_max + d, rect.bottom())),
                    0.0,
                    fg,
                );
            }
            _ => return false,
        }
        return true;
    }

    false
}

/// Encodes non-text keyboard events (arrows, control keys, function keys, enter, backspace, etc.)
/// into standard XTerm/VT100 escape sequences.
///
/// - `Ctrl+<letter>` maps to ASCII C0 control codes (`0x01..=0x1A`), plus `[`/`\`/`]`/`Space`.
/// - `app_cursor` switches arrow keys between normal CSI (`\x1b[A..D`) and DECCKM SS3 (`\x1bOA..D`).
/// - Holding `Alt` prepends `0x1B` (`ESC`) to the encoded non-control key sequence.
fn encode_key(key: Key, mods: Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    if mods.ctrl && !mods.alt {
        let ctrl_byte = match key {
            Key::A => Some(0x01),
            Key::B => Some(0x02),
            Key::C => Some(0x03),
            Key::D => Some(0x04),
            Key::E => Some(0x05),
            Key::F => Some(0x06),
            Key::G => Some(0x07),
            Key::H => Some(0x08),
            Key::I => Some(0x09),
            Key::J => Some(0x0A),
            Key::K => Some(0x0B),
            Key::L => Some(0x0C),
            Key::M => Some(0x0D),
            Key::N => Some(0x0E),
            Key::O => Some(0x0F),
            Key::P => Some(0x10),
            Key::Q => Some(0x11),
            Key::R => Some(0x12),
            Key::S => Some(0x13),
            Key::T => Some(0x14),
            Key::U => Some(0x15),
            Key::V => Some(0x16),
            Key::W => Some(0x17),
            Key::X => Some(0x18),
            Key::Y => Some(0x19),
            Key::Z => Some(0x1A),
            Key::OpenBracket => Some(0x1B),
            Key::Backslash => Some(0x1C),
            Key::CloseBracket => Some(0x1D),
            Key::Space => Some(0x00),
            _ => None,
        };
        if let Some(b) = ctrl_byte {
            return Some(vec![b]);
        }
    }

    let bytes: &[u8] = match key {
        Key::Enter => b"\r",
        Key::Backspace => b"\x7f",
        Key::Tab => {
            if mods.shift {
                b"\x1b[Z"
            } else {
                b"\t"
            }
        }
        Key::Escape => b"\x1b",
        Key::ArrowUp => {
            if app_cursor {
                b"\x1bOA"
            } else {
                b"\x1b[A"
            }
        }
        Key::ArrowDown => {
            if app_cursor {
                b"\x1bOB"
            } else {
                b"\x1b[B"
            }
        }
        Key::ArrowRight => {
            if app_cursor {
                b"\x1bOC"
            } else {
                b"\x1b[C"
            }
        }
        Key::ArrowLeft => {
            if app_cursor {
                b"\x1bOD"
            } else {
                b"\x1b[D"
            }
        }
        Key::Home => b"\x1b[H",
        Key::End => b"\x1b[F",
        Key::Insert => b"\x1b[2~",
        Key::Delete => b"\x1b[3~",
        Key::PageUp => b"\x1b[5~",
        Key::PageDown => b"\x1b[6~",
        Key::F1 => b"\x1bOP",
        Key::F2 => b"\x1bOQ",
        Key::F3 => b"\x1bOR",
        Key::F4 => b"\x1bOS",
        Key::F5 => b"\x1b[15~",
        Key::F6 => b"\x1b[17~",
        Key::F7 => b"\x1b[18~",
        Key::F8 => b"\x1b[19~",
        Key::F9 => b"\x1b[20~",
        Key::F10 => b"\x1b[21~",
        Key::F11 => b"\x1b[23~",
        Key::F12 => b"\x1b[24~",
        _ => return None,
    };

    if mods.alt {
        let mut seq = Vec::with_capacity(bytes.len() + 1);
        seq.push(0x1B);
        seq.extend_from_slice(bytes);
        Some(seq)
    } else {
        Some(bytes.to_vec())
    }
}

/// Semantic mouse event forwarded to [`encode_mouse_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MouseAction {
    /// Mouse button pressed (`0` = Left, `1` = Middle, `2` = Right).
    Press(u8),
    /// Mouse button released (`0` = Left, `1` = Middle, `2` = Right).
    Release(u8),
    /// Pointer moved to a new cell while holding `Some(button)` or hovering (`None`).
    Motion(Option<u8>),
    /// Scroll wheel tick (`64` = Up, `65` = Down, `66` = Left, `67` = Right).
    Wheel(u8),
}

/// Maps an `egui` pointer button to its XTerm mouse protocol button code.
fn pointer_button_to_xterm(button: PointerButton) -> Option<u8> {
    match button {
        PointerButton::Primary => Some(0),
        PointerButton::Middle => Some(1),
        PointerButton::Secondary => Some(2),
        _ => None,
    }
}

/// Returns `true` for characters that belong to a contiguous word during double-click selection.
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '~' | '@')
}

/// Encodes a local mouse action at 0-based cell `(row, col)` into the XTerm wire sequence
/// requested by the remote TUI (`Default` X10/VT200, `Utf8` `?1005h`, or `Sgr` `?1006h`).
///
/// Returns `None` if the active `mode` does not report `action` (e.g., releases in X10
/// `Press`-only mode) or if coordinates exceed the representable range of `Default`/`Utf8` encoding.
fn encode_mouse_event(
    mode: MouseProtocolMode,
    encoding: MouseProtocolEncoding,
    action: MouseAction,
    row: u16,
    col: u16,
    mods: Modifiers,
) -> Option<Vec<u8>> {
    // Filter actions according to the active XTerm tracking mode.
    match (mode, action) {
        (MouseProtocolMode::None, _) => return None,
        (MouseProtocolMode::Press, MouseAction::Press(_) | MouseAction::Wheel(_)) => {}
        (MouseProtocolMode::Press, _) => return None,
        (MouseProtocolMode::PressRelease, MouseAction::Motion(_)) => return None,
        (MouseProtocolMode::ButtonMotion, MouseAction::Motion(None)) => return None,
        _ => {}
    }

    // X10 (`Press`) mode omits keyboard modifier bits per the XTerm specification.
    let mod_bits: u8 = if mode == MouseProtocolMode::Press {
        0
    } else {
        (if mods.shift { 4 } else { 0 })
            | (if mods.alt { 8 } else { 0 })
            | (if mods.ctrl { 16 } else { 0 })
    };

    let (cb, is_release) = match action {
        MouseAction::Press(btn) => (btn | mod_bits, false),
        MouseAction::Release(btn) => match encoding {
            // SGR preserves the released button number and distinguishes release with trailing `m`.
            MouseProtocolEncoding::Sgr => (btn | mod_bits, true),
            // Legacy Default and UTF-8 encodings use button code `3` to signal any release.
            MouseProtocolEncoding::Default | MouseProtocolEncoding::Utf8 => (3 | mod_bits, true),
        },
        MouseAction::Motion(Some(btn)) => ((btn | 32) | mod_bits, false),
        MouseAction::Motion(None) => ((3 | 32) | mod_bits, false),
        MouseAction::Wheel(btn) => (btn | mod_bits, false),
    };

    // XTerm mouse coordinates are 1-based (`col + 1`, `row + 1`).
    let cx = u32::from(col) + 1;
    let cy = u32::from(row) + 1;

    match encoding {
        MouseProtocolEncoding::Sgr => {
            let suffix = if is_release { 'm' } else { 'M' };
            Some(format!("\x1b[<{cb};{cx};{cy}{suffix}").into_bytes())
        }
        MouseProtocolEncoding::Default => {
            // Legacy single-byte encoding adds 32 and cannot represent coordinates > 223 (`223+32=255`).
            if cx > 223 || cy > 223 {
                return None;
            }
            Some(vec![
                0x1B,
                b'[',
                b'M',
                cb.saturating_add(32),
                (cx as u8).saturating_add(32),
                (cy as u8).saturating_add(32),
            ])
        }
        MouseProtocolEncoding::Utf8 => {
            // UTF-8 mode (`?1005h`) encodes `(val + 32)` as Unicode scalars up to 2047 (`coord <= 2015`).
            if cx > 2015 || cy > 2015 {
                return None;
            }
            let c_cb = char::from_u32(u32::from(cb) + 32)?;
            let c_x = char::from_u32(cx + 32)?;
            let c_y = char::from_u32(cy + 32)?;
            let mut out = Vec::with_capacity(9);
            out.extend_from_slice(b"\x1b[M");
            let mut buf = [0u8; 4];
            out.extend_from_slice(c_cb.encode_utf8(&mut buf).as_bytes());
            out.extend_from_slice(c_x.encode_utf8(&mut buf).as_bytes());
            out.extend_from_slice(c_y.encode_utf8(&mut buf).as_bytes());
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frostssh_core::TerminalTypeCatalog;

    #[test]
    fn encodes_ctrl_and_arrow_keys_correctly() {
        assert_eq!(encode_key(Key::C, Modifiers::CTRL, false), Some(vec![0x03]));
        assert_eq!(
            encode_key(Key::ArrowUp, Modifiers::NONE, false),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            encode_key(Key::ArrowUp, Modifiers::NONE, true),
            Some(b"\x1bOA".to_vec())
        );
        assert_eq!(
            encode_key(Key::Tab, Modifiers::SHIFT, false),
            Some(b"\x1b[Z".to_vec())
        );
    }

    #[test]
    fn vt100_widget_processes_ansi_and_extracts_selection() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        w.process_bytes(b"\x1b[32mHello FrostSSH\x1b[0m\r\nLine 2");
        w.selection_start = Some((0, 0));
        w.selection_end = Some((0, 13));
        assert_eq!(w.selected_text().as_deref(), Some("Hello FrostSSH"));
    }

    #[test]
    fn btop_hvp_and_rep_sequences_position_cursor_correctly() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        // btop uses CSI row;col f (HVP) and CSI n b (REP) and split packets
        w.process_bytes(b"\x1b[3;5");
        w.process_bytes(b"f20:45:02");
        // Overwrite same position with updated clock using HVP
        w.process_bytes(b"\x1b[3;5f20:45:03");
        // Repeat box-drawing horizontal bar 4 times at row 4, col 1 using REP
        w.process_bytes("\x1b[4;1f─\x1b[4b".as_bytes());

        w.selection_start = Some((2, 4));
        w.selection_end = Some((2, 11));
        assert_eq!(w.selected_text().as_deref(), Some("20:45:03"));

        w.selection_start = Some((3, 0));
        w.selection_end = Some((3, 4));
        assert_eq!(w.selected_text().as_deref(), Some("─────"));
    }

    #[test]
    fn dsr_and_da1_queries_return_valid_responses() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        w.process_bytes(b"\x1b[5;10f");
        let reply = w.process_bytes(b"\x1b[6n\x1b[0c");
        assert_eq!(reply, b"\x1b[5;10R\x1b[?62;22c");
    }

    #[test]
    fn all_terminal_themes_resolve_distinct_palettes() {
        for name in TerminalTypeCatalog::TERMINAL_THEMES {
            let p = TerminalPalette::by_name(name);
            assert_ne!(p.background, p.foreground, "theme {name} bg == fg");
        }
    }

    #[test]
    fn encodes_sgr_default_and_utf8_mouse_events() {
        // SGR press, release, motion, wheel, and Ctrl+Alt modifiers (`1-based` coords: col=9->10, row=4->5)
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::PressRelease,
                MouseProtocolEncoding::Sgr,
                MouseAction::Press(0),
                4,
                9,
                Modifiers::NONE,
            ),
            Some(b"\x1b[<0;10;5M".to_vec())
        );
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::PressRelease,
                MouseProtocolEncoding::Sgr,
                MouseAction::Release(0),
                4,
                9,
                Modifiers::NONE,
            ),
            Some(b"\x1b[<0;10;5m".to_vec())
        );
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::ButtonMotion,
                MouseProtocolEncoding::Sgr,
                MouseAction::Motion(Some(0)),
                4,
                9,
                Modifiers::CTRL,
            ),
            Some(b"\x1b[<48;10;5M".to_vec())
        );
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::AnyMotion,
                MouseProtocolEncoding::Sgr,
                MouseAction::Motion(None),
                0,
                0,
                Modifiers::NONE,
            ),
            Some(b"\x1b[<35;1;1M".to_vec())
        );
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::PressRelease,
                MouseProtocolEncoding::Sgr,
                MouseAction::Wheel(64),
                2,
                3,
                Modifiers::NONE,
            ),
            Some(b"\x1b[<64;4;3M".to_vec())
        );

        // X10 Press-only mode suppresses releases and motion
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::Press,
                MouseProtocolEncoding::Default,
                MouseAction::Release(0),
                0,
                0,
                Modifiers::NONE,
            ),
            None
        );

        // Legacy Default encoding uses `3` for release and rejects coords > 223
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::PressRelease,
                MouseProtocolEncoding::Default,
                MouseAction::Release(2),
                0,
                0,
                Modifiers::NONE,
            ),
            Some(vec![0x1B, b'[', b'M', 35, 33, 33])
        );
        assert_eq!(
            encode_mouse_event(
                MouseProtocolMode::PressRelease,
                MouseProtocolEncoding::Default,
                MouseAction::Press(0),
                0,
                250,
                Modifiers::NONE,
            ),
            None
        );

        // UTF-8 encoding handles coordinates > 223 cleanly
        let utf8_ev = encode_mouse_event(
            MouseProtocolMode::PressRelease,
            MouseProtocolEncoding::Utf8,
            MouseAction::Press(0),
            0,
            250,
            Modifiers::NONE,
        )
        .expect("utf8 mouse event");
        assert!(utf8_ev.starts_with(b"\x1b[M "));
        assert!(utf8_ev.len() > 6);
    }

    #[test]
    fn mouse_protocol_and_bracketed_paste_modes_are_tracked() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        assert!(!w.is_mouse_reporting());
        assert_eq!(w.format_paste("echo hi"), b"echo hi");

        // Enable SGR mouse tracking (`?1002h` + `?1006h`) and bracketed paste (`?2004h`)
        w.process_bytes(b"\x1b[?1002h\x1b[?1006h\x1b[?2004h");
        assert!(w.is_mouse_reporting());
        assert_eq!(
            w.parser.screen().mouse_protocol_mode(),
            MouseProtocolMode::ButtonMotion
        );
        assert_eq!(
            w.parser.screen().mouse_protocol_encoding(),
            MouseProtocolEncoding::Sgr
        );
        assert_eq!(w.format_paste("ls -la"), b"\x1b[200~ls -la\x1b[201~");

        // Disable mouse tracking (`?1002l`)
        w.process_bytes(b"\x1b[?1002l");
        assert!(!w.is_mouse_reporting());
    }

    #[test]
    fn double_click_word_and_triple_click_line_selection() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        w.process_bytes(b"ssh bfrost@pi-hole.frost.local -p 22\r\nsecond line");

        // Double-click inside `bfrost@pi-hole.frost.local`
        w.select_word_at(0, 8);
        assert_eq!(
            w.selected_text().as_deref(),
            Some("bfrost@pi-hole.frost.local")
        );

        // Triple-click selects full first line
        w.select_line_at(0);
        assert_eq!(
            w.selected_text().as_deref(),
            Some("ssh bfrost@pi-hole.frost.local -p 22")
        );
    }

    #[test]
    fn dec_special_graphics_acs_draws_iftop_borders_and_rep() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        // G0 DEC Special Graphics (`ESC ( 0`) + `REP` (`CSI 3 b`) + back to ASCII (`ESC ( B`)
        w.process_bytes(b"\x1b(0mq\x1b[3bvqq\x1b(B ok\r\n");
        // G1 DEC Special Graphics (`ESC ) 0`) invoked with SO (`0x0E`) and exited with SI (`0x0F`)
        w.process_bytes(b"\x1b)0\x0elqxk\x0f plain");

        w.select_line_at(0);
        assert_eq!(w.selected_text().as_deref(), Some("└────┴── ok"));

        w.select_line_at(1);
        assert_eq!(w.selected_text().as_deref(), Some("┌─│┐ plain"));
    }

    #[test]
    fn arrow_tab_and_escape_keys_stay_in_terminal_without_cycling_ui_focus() {
        let ctx = egui::Context::default();
        let palette = TerminalPalette::by_name("Frost Dark");
        let mut widget = TerminalEmulatorWidget::new(80, 24, 500);

        let run_frame = |widget: &mut TerminalEmulatorWidget,
                         events: Vec<Event>,
                         allow_input: bool|
         -> (TerminalWidgetOutput, Option<egui::Id>, egui::Id, egui::Id) {
            let mut raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 700.0))),
                events,
                ..Default::default()
            };
            raw.focused = true;

            let mut out = TerminalWidgetOutput::default();
            let mut btn_left_id = egui::Id::NULL;
            let mut btn_right_id = egui::Id::NULL;

            let _ = ctx.run(raw, |ctx| {
                egui::SidePanel::left("test_sidebar").show(ctx, |ui| {
                    btn_left_id = ui.button("Hosts").id;
                    let _ = ui.button("SCP");
                });
                egui::TopBottomPanel::top("test_toolbar").show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let _ = ui.button("Paste");
                        btn_right_id = ui.button("Disconnect").id;
                    });
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    out = widget.show(
                        ui,
                        &palette,
                        14.0,
                        TerminalCursorStyle::Block,
                        false,
                        true,
                        allow_input,
                    );
                });
            });

            let focused = ctx.memory(|m| m.focused());
            (out, focused, btn_left_id, btn_right_id)
        };

        // Frame 1: terminal requests focus; Frame 2: focus lock filter latches.
        let (_, focused1, btn_left, btn_right) = run_frame(&mut widget, Vec::new(), true);
        let term_id = focused1.expect("terminal should acquire focus");
        assert_ne!(term_id, btn_left);
        assert_ne!(term_id, btn_right);

        let (_, focused2, _, _) = run_frame(&mut widget, Vec::new(), true);
        assert_eq!(focused2, Some(term_id));

        // Send Left, Right, Up, Down, Tab, and Escape — none may move focus to toolbar/sidebar.
        let key_cases: &[(Key, &[u8])] = &[
            (Key::ArrowLeft, b"\x1b[D"),
            (Key::ArrowRight, b"\x1b[C"),
            (Key::ArrowUp, b"\x1b[A"),
            (Key::ArrowDown, b"\x1b[B"),
            (Key::Tab, b"\t"),
            (Key::Escape, b"\x1b"),
        ];

        for &(key, expected) in key_cases {
            let ev = Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            };
            let (out, focused, _, _) = run_frame(&mut widget, vec![ev], true);
            assert_eq!(
                out.input_bytes, expected,
                "key {key:?} should emit expected escape sequence"
            );
            assert_eq!(
                focused,
                Some(term_id),
                "key {key:?} must not move egui focus away from terminal"
            );
        }

        // When a blocking modal opens (`allow_input = false`), terminal releases focus and ignores keys.
        let ev = Event::Key {
            key: Key::ArrowLeft,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let (out, focused, _, _) = run_frame(&mut widget, vec![ev], false);
        assert!(out.input_bytes.is_empty());
        assert_ne!(focused, Some(term_id));
    }

    #[test]
    fn ctrl_c_sends_sigint_ctrl_shift_c_copies_and_ctrl_x_sends_can() {
        let ctx = egui::Context::default();
        let palette = TerminalPalette::by_name("Frost Dark");
        let mut widget = TerminalEmulatorWidget::new(80, 24, 500);
        widget.process_bytes(b"ping 8.8.8.8\r\n");

        let run_frame = |widget: &mut TerminalEmulatorWidget,
                         modifiers: Modifiers,
                         events: Vec<Event>|
         -> TerminalWidgetOutput {
            let mut raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 500.0))),
                modifiers,
                events,
                ..Default::default()
            };
            raw.focused = true;
            let mut out = TerminalWidgetOutput::default();
            let _ = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    out = widget.show(
                        ui,
                        &palette,
                        14.0,
                        TerminalCursorStyle::Block,
                        false,
                        true,
                        true,
                    );
                });
            });
            out
        };

        // Prime focus and focus-lock filter.
        let _ = run_frame(&mut widget, Modifiers::NONE, Vec::new());
        let _ = run_frame(&mut widget, Modifiers::NONE, Vec::new());

        // Plain Ctrl+C (emitted by egui-winit as Event::Copy with CTRL, no SHIFT)
        // must send 0x03 even when text is selected.
        widget.selection_start = Some((0, 0));
        widget.selection_end = Some((0, 11));
        let out = run_frame(&mut widget, Modifiers::CTRL, vec![Event::Copy]);
        assert_eq!(out.input_bytes, vec![0x03]);
        assert_eq!(out.copy_text, None);

        // Ctrl+Shift+C (emitted by egui-winit as Event::Copy with CTRL | SHIFT)
        // copies selected text, clears selection, and sends no bytes.
        let out = run_frame(
            &mut widget,
            Modifiers::CTRL | Modifiers::SHIFT,
            vec![Event::Copy],
        );
        assert!(out.input_bytes.is_empty());
        assert_eq!(out.copy_text.as_deref(), Some("ping 8.8.8.8"));
        assert_eq!(widget.selected_text(), None);

        // Plain Ctrl+X (emitted by egui-winit as Event::Cut with CTRL) sends 0x18 (^X).
        let out = run_frame(&mut widget, Modifiers::CTRL, vec![Event::Cut]);
        assert_eq!(out.input_bytes, vec![0x18]);
    }

    #[test]
    fn special_glyph_renderer_handles_braille_blocks_meters_and_rounded_corners() {
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 480.0))),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let painter = ui.painter();
                let cell = Rect::from_min_size(Pos2::new(10.0, 10.0), Vec2::new(8.0, 16.0));
                for ppp in [1.0_f32, 1.25, 1.5, 2.0] {
                    for ch in [
                        '⠀', '⣀', '⣿', '▁', '▄', '█', '■', '─', '│', '┌', '┐', '└', '┘', '╭', '╮',
                        '╰', '╯', '┼', '═', '║',
                    ] {
                        assert!(
                            paint_special_glyph(painter, cell, ch, Color32::WHITE, ppp),
                            "expected custom vector glyph for {ch:?} at ppp={ppp}"
                        );
                    }
                    assert!(!paint_special_glyph(painter, cell, 'A', Color32::WHITE, ppp));
                }
            });
        });
    }

    #[test]
    fn truecolor_toggle_renders_exact_rgb_when_enabled_and_quantizes_when_disabled() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);
        // Emit both ITU T.416 colon-delimited (`38:2::R:G:B`) and semicolon (`48;2;R;G;B`) RGB.
        w.process_bytes(b"\x1b[38:2::201:73:142;48;2;18;22;28mX");

        let cell = w.parser.screen().cell(0, 0).expect("cell (0,0)");
        assert_eq!(cell.fgcolor(), vt100::Color::Rgb(201, 73, 142));
        assert_eq!(cell.bgcolor(), vt100::Color::Rgb(18, 22, 28));

        let palette = TerminalPalette::by_name("Frost Dark");
        // Truecolor ON: exact 24-bit RGB passes through untouched.
        assert_eq!(
            palette.resolve_color(cell.fgcolor(), true, true),
            Color32::from_rgb(201, 73, 142)
        );
        // Truecolor OFF: RGB quantizes cleanly onto the 256-color xterm cube / grayscale ramp.
        let quantized_fg = palette.resolve_color(cell.fgcolor(), true, false);
        assert_ne!(quantized_fg, Color32::from_rgb(201, 73, 142));
        // Exact xterm cube color (215, 95, 135) maps losslessly.
        assert_eq!(
            palette.resolve_color(vt100::Color::Rgb(215, 95, 135), true, false),
            Color32::from_rgb(215, 95, 135)
        );
    }

    #[test]
    fn vim_da2_and_osc_10_11_color_queries_return_active_theme_colors() {
        let mut w = TerminalEmulatorWidget::new(80, 24, 500);

        // DA2 (`CSI > c` and `CSI > 0 c`) tells Vim the terminal is XTerm-compatible.
        assert_eq!(w.process_bytes(b"\x1b[>c"), b"\x1b[>41;380;0c");
        assert_eq!(w.process_bytes(b"\x1b[>0c"), b"\x1b[>41;380;0c");

        // Frost Dark (`#e6edf3` fg, `#0d1117` bg) with BEL terminator split across SSH packets.
        let mut reply = w.process_bytes(b"\x1b]10;");
        reply.extend(w.process_bytes(b"?\x07\x1b]11;?\x07"));
        assert_eq!(
            reply,
            b"\x1b]10;rgb:e6e6/eded/f3f3\x07\x1b]11;rgb:0d0d/1111/1717\x07"
        );

        // Switching to Frost Light (`#1e293b` fg, `#f8fafc` bg) with ST terminator (`ESC \`).
        let light = TerminalPalette::by_name("Frost Light");
        w.set_palette_colors(light.foreground, light.background);
        assert_eq!(
            w.process_bytes(b"\x1b]11;?\x1b\\"),
            b"\x1b]11;rgb:f8f8/fafa/fcfc\x1b\\"
        );

        // Non-query OSC (window title) passes through cleanly without emitting replies or visible text.
        assert!(w.process_bytes(b"\x1b]0;vim /etc/resolv.conf\x07ok").is_empty());
        w.select_line_at(0);
        assert_eq!(w.selected_text().as_deref(), Some("ok"));
    }
}
