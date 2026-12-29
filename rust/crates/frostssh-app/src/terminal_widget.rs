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

use egui::{Color32, Event, FontId, Key, Modifiers, Pos2, Rect, Sense, Stroke, Vec2};
use frostssh_core::TerminalCursorStyle;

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
    /// Partial multi-byte UTF-8 sequence buffer used to decode `last_char` for `REP`.
    utf8_buf: Vec<u8>,
    /// Expected total byte length (`2..=4`) of the in-progress UTF-8 scalar, or `0` if idle.
    utf8_expected: usize,
    /// Most recently printed printable Unicode scalar, repeated by `CSI n b` (`REP`).
    last_char: Option<char>,
}

/// Byte-level state machine for [`AnsiNormalizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NormState {
    /// Outside any escape sequence; bytes pass through verbatim while tracking `last_char`.
    Normal,
    /// Saw `0x1B` (`ESC`) and waiting for the introducer byte (e.g. `[` for CSI or `E` for NEL).
    Esc,
    /// Inside a CSI sequence (`ESC [`), accumulating parameter/intermediate bytes until final byte.
    Csi,
}

/// Output actions produced by [`AnsiNormalizer::feed`] in strict stream order.
enum NormAction {
    /// Normalized byte chunk ready to feed into `vt100::Parser::process`.
    Emit(Vec<u8>),
    /// Remote requested `DSR` (`CSI 6 n`); flush prior bytes first so cursor coords are accurate.
    QueryCursorPosition,
    /// Remote requested `DA1` (`CSI c` / `CSI 0 c`); reply with VT220/ANSI device attributes.
    QueryDeviceAttributes,
}

impl AnsiNormalizer {
    /// Creates a fresh streaming normalizer in [`NormState::Normal`].
    fn new() -> Self {
        Self {
            state: NormState::Normal,
            csi_buf: Vec::with_capacity(64),
            utf8_buf: Vec::with_capacity(4),
            utf8_expected: 0,
            last_char: None,
        }
    }

    /// Resets all in-flight escape/UTF-8 buffers (called when the terminal screen is cleared).
    fn reset(&mut self) {
        self.state = NormState::Normal;
        self.csi_buf.clear();
        self.utf8_buf.clear();
        self.utf8_expected = 0;
        self.last_char = None;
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
                    b'E' => {
                        // ESC E (NEL - Next Line) -> CR + LF
                        out.extend_from_slice(b"\r\n");
                        self.state = NormState::Normal;
                    }
                    _ => {
                        out.push(0x1B);
                        out.push(b);
                        self.state = NormState::Normal;
                    }
                },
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

    /// Translates a completed CSI sequence into `vt100`-compatible bytes or a query action.
    ///
    /// Sequences carrying private parameter prefixes (`?`, `>`, `<`, `=`) are forwarded
    /// untouched so DEC private modes (e.g. alternate screen, DECCKM, cursor visibility)
    /// reach `vt100` unmodified.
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
/// plus `AnsiNormalizer` (HVP/REP/CNL/CPL/SCOSC/DSR/DA1) and pixel-perfect Braille/Block/Box rendering.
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
}

impl TerminalEmulatorWidget {
    /// Creates a new terminal emulator sized to at least `20x5` cells with the
    /// requested `scrollback_limit`.
    pub fn new(cols: u16, rows: u16, scrollback_limit: usize) -> Self {
        let safe_cols = cols.max(20);
        let safe_rows = rows.max(5);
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
        }
    }

    /// Returns the current terminal width in character columns.
    pub fn cols(&self) -> u16 {
        self.cols
    }

    /// Returns the current terminal height in character rows.
    pub fn rows(&self) -> u16 {
        self.rows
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
        self.clear_selection();
    }

    /// Clears the active mouse text selection, if any.
    pub fn clear_selection(&mut self) {
        self.selection_start = None;
        self.selection_end = None;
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
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        palette: &TerminalPalette,
        font_size: f32,
        cursor_style: TerminalCursorStyle,
        cursor_blink: bool,
        allow_input: bool,
    ) -> TerminalWidgetOutput {
        let mut out = TerminalWidgetOutput::default();

        let available = ui.available_size();
        let size = Vec2::new(available.x.max(200.0), available.y.max(120.0));
        let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());

        let font_id = FontId::monospace(font_size);
        let (cell_w, cell_h) = ui.fonts(|f| {
            let w = f.glyph_width(&font_id, 'M').max(font_size * 0.5);
            let h = f.row_height(&font_id).max(font_size * 1.1);
            (w, h)
        });

        let pad_x = 8.0;
        let pad_y = 6.0;
        let inner = rect.shrink2(Vec2::new(pad_x, pad_y));

        let new_cols = ((inner.width() / cell_w).floor() as u16).max(20);
        let new_rows = ((inner.height() / cell_h).floor() as u16).max(5);

        if new_cols != self.cols || new_rows != self.rows {
            self.cols = new_cols;
            self.rows = new_rows;
            self.parser.set_size(new_rows, new_cols);
            self.clear_selection();
            out.resized = Some((new_cols, new_rows));
        }

        // Focus handling: click focuses terminal so keyboard input flows smoothly.
        if response.clicked() || response.drag_started() {
            response.request_focus();
        }
        let has_focus = response.has_focus() || allow_input && !ui.ctx().wants_keyboard_input();

        // Mouse wheel scrollback
        if response.hovered() {
            let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll_y.abs() > 1.0 {
                let delta_lines = (scroll_y / cell_h).round() as isize;
                if delta_lines != 0 {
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

        // Mouse selection (left drag)
        let pos_to_cell = |pos: Pos2| -> (u16, u16) {
            let col = (((pos.x - inner.left()) / cell_w).floor() as i32)
                .clamp(0, i32::from(self.cols.saturating_sub(1))) as u16;
            let row = (((pos.y - inner.top()) / cell_h).floor() as i32)
                .clamp(0, i32::from(self.rows.saturating_sub(1))) as u16;
            (row, col)
        };

        if response.drag_started_by(egui::PointerButton::Primary)
            && let Some(pos) = response.interact_pointer_pos()
        {
            let cell = pos_to_cell(pos);
            self.selection_start = Some(cell);
            self.selection_end = Some(cell);
            self.is_selecting = true;
        } else if self.is_selecting && response.dragged_by(egui::PointerButton::Primary) {
            if let Some(pos) = response.interact_pointer_pos() {
                self.selection_end = Some(pos_to_cell(pos));
            }
        } else if response.drag_stopped_by(egui::PointerButton::Primary) {
            self.is_selecting = false;
        } else if response.clicked_by(egui::PointerButton::Primary) {
            self.clear_selection();
        }

        // Right-click copies selection if present, otherwise pastes
        if response.clicked_by(egui::PointerButton::Secondary) {
            if let Some(text) = self.selected_text() {
                out.copy_text = Some(text);
                self.clear_selection();
            } else {
                out.request_paste = true;
            }
        }

        // Keyboard input capture when focused and no modal/text input holds focus
        if allow_input && has_focus {
            // DECCKM (`?1h`) switches arrow keys from CSI (`\x1b[A`) to SS3 (`\x1bOA`)
            // as expected by full-screen TUI apps like `vim`, `less`, and `htop`.
            let app_cursor = self.parser.screen().application_cursor();
            let events = ui.input(|i| i.events.clone());
            for ev in events {
                match ev {
                    Event::Copy => {
                        if let Some(text) = self.selected_text() {
                            out.copy_text = Some(text);
                        }
                    }
                    Event::Paste(text) => {
                        if !text.is_empty() {
                            self.snap_to_bottom();
                            out.input_bytes.extend_from_slice(text.as_bytes());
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

                let mut fg = palette.resolve_color(cell.fgcolor(), true);
                let mut bg = palette.resolve_color(cell.bgcolor(), false);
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
                    // as crisp edge-to-edge vector primitives so btop/htop/tmux look razor sharp.
                    let drawn_custom = single_char
                        .is_some_and(|ch| paint_special_glyph(&painter, cell_rect, ch, fg));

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
/// and common Box Drawing (`U+2500..=U+257F`) characters so TUI apps like `btop`, `htop`,
/// and `tmux` render pixel-aligned with zero missing glyphs or cell-boundary gaps.
///
/// Returns `true` if `ch` was painted via vector primitives, or `false` to fall back to
/// regular monospace font rendering.
fn paint_special_glyph(painter: &egui::Painter, rect: Rect, ch: char, fg: Color32) -> bool {
    let cp = ch as u32;

    // 1. Unicode Braille Patterns (U+2800..=U+28FF): 2x4 dot matrix
    // Each cell is subdivided evenly into 2 columns x 4 rows; each active bit paints a
    // centered 68%-scale rounded dot inside its subcell for high-resolution `btop` graphs.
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
        let col_w = rect.width() / 2.0;
        let row_h = rect.height() / 4.0;
        let dot_w = (col_w * 0.68).max(1.5);
        let dot_h = (row_h * 0.68).max(1.5);
        let pad_x = (col_w - dot_w) * 0.5;
        let pad_y = (row_h - dot_h) * 0.5;

        for (bit, cx, cy) in DOT_MAP {
            if (bits & (1 << bit)) != 0 {
                let x = rect.left() + cx as f32 * col_w + pad_x;
                let y = rect.top() + cy as f32 * row_h + pad_y;
                painter.rect_filled(
                    Rect::from_min_size(Pos2::new(x, y), Vec2::new(dot_w, dot_h)),
                    0.5,
                    fg,
                );
            }
        }
        return true;
    }

    // 2. Unicode Block Elements (U+2580..=U+259F)
    // Painted flush to cell bounds so stacked bar charts, meters, and progress bars join
    // seamlessly without sub-pixel gaps between adjacent rows or columns.
    if (0x2580..=0x259F).contains(&cp) {
        let fill = |r: Rect, color: Color32| {
            painter.rect_filled(r, 0.0, color);
        };
        match ch {
            '▀' => fill(
                Rect::from_min_max(rect.min, Pos2::new(rect.right(), rect.center().y)),
                fg,
            ),
            '▄' => fill(
                Rect::from_min_max(Pos2::new(rect.left(), rect.center().y), rect.max),
                fg,
            ),
            '█' => fill(rect, fg),
            '▌' => fill(
                Rect::from_min_max(rect.min, Pos2::new(rect.center().x, rect.bottom())),
                fg,
            ),
            '▐' => fill(
                Rect::from_min_max(Pos2::new(rect.center().x, rect.top()), rect.max),
                fg,
            ),
            '▁'..='▇' => {
                // Lower fractional blocks: U+2581 (1/8) through U+2587 (7/8) anchored to bottom.
                let eighths = (cp - 0x2580) as f32;
                let h = rect.height() * (eighths / 8.0);
                fill(
                    Rect::from_min_max(Pos2::new(rect.left(), rect.bottom() - h), rect.max),
                    fg,
                );
            }
            '▉'..='▏' => {
                // Left fractional blocks: U+2589 (7/8) down to U+258F (1/8) anchored to left.
                let eighths = (0x2590 - cp) as f32;
                let w = rect.width() * (eighths / 8.0);
                fill(
                    Rect::from_min_max(rect.min, Pos2::new(rect.left() + w, rect.bottom())),
                    fg,
                );
            }
            '░' => fill(rect, fg.linear_multiply(0.25)),
            '▒' => fill(rect, fg.linear_multiply(0.5)),
            '▓' => fill(rect, fg.linear_multiply(0.75)),
            '▔' => fill(
                Rect::from_min_size(rect.min, Vec2::new(rect.width(), (rect.height() / 8.0).max(1.0))),
                fg,
            ),
            '▕' => {
                let w = (rect.width() / 8.0).max(1.0);
                fill(
                    Rect::from_min_max(Pos2::new(rect.right() - w, rect.top()), rect.max),
                    fg,
                );
            }
            _ => return false,
        }
        return true;
    }

    // 2b. Black square meter block used by btop (U+25A0)
    if ch == '■' {
        let inset = rect.shrink2(Vec2::new(rect.width() * 0.12, rect.height() * 0.2));
        painter.rect_filled(inset, 0.0, fg);
        return true;
    }

    // 3. Common Box Drawing lines & corners (U+2500..=U+257F)
    // Segments meet at exact cell edges (`left`, `right`, `top`, `bottom`) and `center`
    // so horizontal/vertical borders and T-junctions connect continuously across cells.
    if (0x2500..=0x257F).contains(&cp) {
        let cx = rect.center().x;
        let cy = rect.center().y;
        let thin = Stroke::new(1.0_f32, fg);
        let thick = Stroke::new(2.0_f32, fg);

        let seg = |a: Pos2, b: Pos2, s: Stroke| {
            painter.line_segment([a, b], s);
        };
        let left = Pos2::new(rect.left(), cy);
        let right = Pos2::new(rect.right(), cy);
        let top = Pos2::new(cx, rect.top());
        let bottom = Pos2::new(cx, rect.bottom());
        let center = Pos2::new(cx, cy);

        match ch {
            '─' => seg(left, right, thin),
            '━' => seg(left, right, thick),
            '│' => seg(top, bottom, thin),
            '┃' => seg(top, bottom, thick),
            '┌' | '╭' => {
                seg(center, right, thin);
                seg(center, bottom, thin);
            }
            '┐' | '╮' => {
                seg(left, center, thin);
                seg(center, bottom, thin);
            }
            '└' | '╰' => {
                seg(center, top, thin);
                seg(center, right, thin);
            }
            '┘' | '╯' => {
                seg(center, top, thin);
                seg(left, center, thin);
            }
            '├' => {
                seg(top, bottom, thin);
                seg(center, right, thin);
            }
            '┤' => {
                seg(top, bottom, thin);
                seg(left, center, thin);
            }
            '┬' => {
                seg(left, right, thin);
                seg(center, bottom, thin);
            }
            '┴' => {
                seg(left, right, thin);
                seg(center, top, thin);
            }
            '┼' => {
                seg(left, right, thin);
                seg(top, bottom, thin);
            }
            '╴' => seg(left, center, thin),
            '╵' => seg(top, center, thin),
            '╶' => seg(center, right, thin),
            '╷' => seg(center, bottom, thin),
            '═' => {
                seg(Pos2::new(rect.left(), cy - 1.5), Pos2::new(rect.right(), cy - 1.5), thin);
                seg(Pos2::new(rect.left(), cy + 1.5), Pos2::new(rect.right(), cy + 1.5), thin);
            }
            '║' => {
                seg(Pos2::new(cx - 1.5, rect.top()), Pos2::new(cx - 1.5, rect.bottom()), thin);
                seg(Pos2::new(cx + 1.5, rect.top()), Pos2::new(cx + 1.5, rect.bottom()), thin);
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
}
