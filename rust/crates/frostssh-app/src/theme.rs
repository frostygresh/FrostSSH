//! Windows 11 Fluent Design theming, terminal color palettes, and system font configuration.
//!
//! This module defines three visual subsystems shared across the UI:
//! - [`TerminalPalette`]: Named 16-color ANSI + cursor/selection palettes paired with
//!   full 256-color (xterm 6x6x6 cube + 24-step grayscale) and 24-bit RGB resolution
//!   for `vt100::Color` values.
//! - [`FluentTokens`] and [`apply_app_theme`]: Semantic Dark and Light color tokens
//!   aligned with WinUI 3 Mica surfaces, mapped onto `egui::Style` and `egui::Visuals`.
//! - [`configure_terminal_fonts`]: Multi-tier system font loader that discovers
//!   `Segoe UI`, `Segoe Fluent Icons`, the user's preferred monospace terminal font,
//!   and symbol fallbacks from OS font directories.

use std::path::PathBuf;
use std::sync::Arc;

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke, Style,
    TextStyle, Visuals,
};

/// Complete 16-color ANSI + UI palette for the terminal emulator widget.
#[derive(Debug, Clone, Copy)]
pub struct TerminalPalette {
    /// Default terminal canvas background color.
    pub background: Color32,
    /// Default terminal text foreground color.
    pub foreground: Color32,
    /// Primary cursor fill/stroke color (also used for focused border and scrollback badge).
    pub cursor: Color32,
    /// Contrasting glyph color rendered inside a solid block cursor.
    pub cursor_accent: Color32,
    /// Translucent overlay color painted over selected terminal cells.
    pub selection_bg: Color32,
    /// Standard 16 ANSI colors: indices `0..=7` normal, `8..=15` bright.
    pub ansi: [Color32; 16],
}

impl TerminalPalette {
    /// Resolves a named terminal color theme from `TerminalTypeCatalog::TERMINAL_THEMES`.
    ///
    /// Unrecognized names fall back to the default `"Frost Dark"` palette.
    pub fn by_name(name: &str) -> Self {
        match name {
            "One Dark" => Self {
                background: hex(0x1e, 0x21, 0x27),
                foreground: hex(0xab, 0xb2, 0xbf),
                cursor: hex(0x52, 0x8b, 0xff),
                cursor_accent: hex(0x1e, 0x21, 0x27),
                selection_bg: Color32::from_rgba_unmultiplied(82, 139, 255, 80),
                ansi: [
                    hex(0x28, 0x2c, 0x34),
                    hex(0xe0, 0x6c, 0x75),
                    hex(0x98, 0xc3, 0x79),
                    hex(0xe5, 0xc0, 0x7b),
                    hex(0x61, 0xaf, 0xef),
                    hex(0xc6, 0x78, 0xdd),
                    hex(0x56, 0xb6, 0xc2),
                    hex(0xdc, 0xdf, 0xe4),
                    hex(0x5c, 0x63, 0x70),
                    hex(0xe0, 0x6c, 0x75),
                    hex(0x98, 0xc3, 0x79),
                    hex(0xe5, 0xc0, 0x7b),
                    hex(0x61, 0xaf, 0xef),
                    hex(0xc6, 0x78, 0xdd),
                    hex(0x56, 0xb6, 0xc2),
                    hex(0xff, 0xff, 0xff),
                ],
            },
            "Dracula" => Self {
                background: hex(0x28, 0x2a, 0x36),
                foreground: hex(0xf8, 0xf8, 0xf2),
                cursor: hex(0xf8, 0xf8, 0xf2),
                cursor_accent: hex(0x28, 0x2a, 0x36),
                selection_bg: Color32::from_rgba_unmultiplied(68, 71, 90, 190),
                ansi: [
                    hex(0x21, 0x22, 0x2c),
                    hex(0xff, 0x55, 0x55),
                    hex(0x50, 0xfa, 0x7b),
                    hex(0xf1, 0xfa, 0x8c),
                    hex(0xbd, 0x93, 0xf9),
                    hex(0xff, 0x79, 0xc6),
                    hex(0x8b, 0xe9, 0xfd),
                    hex(0xf8, 0xf8, 0xf2),
                    hex(0x62, 0x72, 0xa4),
                    hex(0xff, 0x6e, 0x6e),
                    hex(0x69, 0xff, 0x94),
                    hex(0xff, 0xff, 0xa5),
                    hex(0xd6, 0xac, 0xff),
                    hex(0xff, 0x92, 0xdf),
                    hex(0xa4, 0xff, 0xff),
                    hex(0xff, 0xff, 0xff),
                ],
            },
            "Solarized Dark" => Self {
                background: hex(0x00, 0x2b, 0x36),
                foreground: hex(0x83, 0x94, 0x96),
                cursor: hex(0x93, 0xa1, 0xa1),
                cursor_accent: hex(0x00, 0x2b, 0x36),
                selection_bg: Color32::from_rgba_unmultiplied(7, 54, 66, 215),
                ansi: [
                    hex(0x07, 0x36, 0x42),
                    hex(0xdc, 0x32, 0x2f),
                    hex(0x85, 0x99, 0x00),
                    hex(0xb5, 0x89, 0x00),
                    hex(0x26, 0x8b, 0xd2),
                    hex(0xd3, 0x36, 0x82),
                    hex(0x2a, 0xa1, 0x98),
                    hex(0xee, 0xe8, 0xd5),
                    hex(0x00, 0x2b, 0x36),
                    hex(0xcb, 0x4b, 0x16),
                    hex(0x58, 0x6e, 0x75),
                    hex(0x65, 0x7b, 0x83),
                    hex(0x83, 0x94, 0x96),
                    hex(0x6c, 0x71, 0xc4),
                    hex(0x93, 0xa1, 0xa1),
                    hex(0xfd, 0xf6, 0xe3),
                ],
            },
            "Catppuccin Mocha" => Self {
                background: hex(0x1e, 0x1e, 0x2e),
                foreground: hex(0xcd, 0xd6, 0xf4),
                cursor: hex(0xf5, 0xe0, 0xdc),
                cursor_accent: hex(0x1e, 0x1e, 0x2e),
                selection_bg: Color32::from_rgba_unmultiplied(88, 91, 112, 130),
                ansi: [
                    hex(0x45, 0x47, 0x5a),
                    hex(0xf3, 0x8b, 0xa8),
                    hex(0xa6, 0xe3, 0xa1),
                    hex(0xf9, 0xe2, 0xaf),
                    hex(0x89, 0xb4, 0xfa),
                    hex(0xf5, 0xc2, 0xe7),
                    hex(0x94, 0xe2, 0xd5),
                    hex(0xba, 0xc2, 0xde),
                    hex(0x58, 0x5b, 0x70),
                    hex(0xf3, 0x8b, 0xa8),
                    hex(0xa6, 0xe3, 0xa1),
                    hex(0xf9, 0xe2, 0xaf),
                    hex(0x89, 0xb4, 0xfa),
                    hex(0xf5, 0xc2, 0xe7),
                    hex(0x94, 0xe2, 0xd5),
                    hex(0xa6, 0xad, 0xc8),
                ],
            },
            "Frost Light" => Self {
                background: hex(0xf8, 0xfa, 0xfc),
                foreground: hex(0x1e, 0x29, 0x3b),
                cursor: hex(0x02, 0x84, 0xc7),
                cursor_accent: hex(0xf8, 0xfa, 0xfc),
                selection_bg: Color32::from_rgba_unmultiplied(2, 132, 199, 64),
                ansi: [
                    hex(0x1e, 0x29, 0x3b),
                    hex(0xdc, 0x26, 0x26),
                    hex(0x16, 0xa3, 0x4a),
                    hex(0xca, 0x8a, 0x04),
                    hex(0x25, 0x63, 0xeb),
                    hex(0x93, 0x33, 0xea),
                    hex(0x08, 0x91, 0xb2),
                    hex(0x64, 0x74, 0x8b),
                    hex(0x47, 0x55, 0x69),
                    hex(0xef, 0x44, 0x44),
                    hex(0x22, 0xc5, 0x5e),
                    hex(0xea, 0xb3, 0x08),
                    hex(0x3b, 0x82, 0xf6),
                    hex(0xa8, 0x55, 0xf7),
                    hex(0x06, 0xb6, 0xd4),
                    hex(0x0f, 0x17, 0x2a),
                ],
            },
            _ => Self {
                background: hex(0x0d, 0x11, 0x17),
                foreground: hex(0xe6, 0xed, 0xf3),
                cursor: hex(0x58, 0xa6, 0xff),
                cursor_accent: hex(0x0d, 0x11, 0x17),
                selection_bg: Color32::from_rgba_unmultiplied(88, 166, 255, 90),
                ansi: [
                    hex(0x48, 0x4f, 0x58),
                    hex(0xff, 0x7b, 0x72),
                    hex(0x3f, 0xb9, 0x50),
                    hex(0xd2, 0x99, 0x22),
                    hex(0x58, 0xa6, 0xff),
                    hex(0xbc, 0x8c, 0xff),
                    hex(0x39, 0xc5, 0xcf),
                    hex(0xb1, 0xba, 0xc4),
                    hex(0x6e, 0x76, 0x81),
                    hex(0xff, 0xa1, 0x98),
                    hex(0x56, 0xd3, 0x64),
                    hex(0xe3, 0xb3, 0x41),
                    hex(0x79, 0xc0, 0xff),
                    hex(0xd2, 0xa8, 0xff),
                    hex(0x56, 0xd4, 0xdd),
                    hex(0xf0, 0xf6, 0xfc),
                ],
            },
        }
    }

    /// Converts a `vt100::Color` cell attribute into a concrete `egui::Color32`, optionally
    /// quantizing 24-bit RGB colors down to the nearest xterm-256 palette index when
    /// `enable_truecolor` is `false`.
    ///
    /// When `color` is `vt100::Color::Default`, `is_fg` selects between
    /// [`Self::foreground`] and [`Self::background`].
    pub fn resolve_color(
        &self,
        color: vt100::Color,
        is_fg: bool,
        enable_truecolor: bool,
    ) -> Color32 {
        match color {
            vt100::Color::Default => {
                if is_fg {
                    self.foreground
                } else {
                    self.background
                }
            }
            vt100::Color::Idx(idx) => self.resolve_idx(idx),
            vt100::Color::Rgb(r, g, b) => {
                if enable_truecolor {
                    Color32::from_rgb(r, g, b)
                } else {
                    self.resolve_idx(rgb_to_xterm256(r, g, b))
                }
            }
        }
    }

    /// Maps an xterm 256-color index into RGB space:
    /// - `0..=15`: theme-defined 16-color ANSI palette.
    /// - `16..=231`: standard 6x6x6 RGB color cube (`0, 95, 135, 175, 215, 255`).
    /// - `232..=255`: 24-step grayscale ramp (`8..=238` in increments of `10`).
    fn resolve_idx(&self, idx: u8) -> Color32 {
        if idx < 16 {
            self.ansi[idx as usize]
        } else if idx < 232 {
            let n = idx - 16;
            let r = n / 36;
            let g = (n % 36) / 6;
            let b = n % 6;
            let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            Color32::from_rgb(level(r), level(g), level(b))
        } else {
            let gray = 8 + (idx - 232) * 10;
            Color32::from_rgb(gray, gray, gray)
        }
    }
}

/// Maps a 24-bit RGB color to the closest index in the standard xterm-256 palette (`16..=255`)
/// using Euclidean RGB distance across the 6×6×6 color cube (`16..=231`) and 24-step grayscale
/// ramp (`232..=255`).
pub fn rgb_to_xterm256(r: u8, g: u8, b: u8) -> u8 {
    const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

    let mut best_idx = 16u8;
    let mut best_dist = u32::MAX;

    let mut consider = |idx: u8, cr: u8, cg: u8, cb: u8| {
        let dr = i32::from(r) - i32::from(cr);
        let dg = i32::from(g) - i32::from(cg);
        let db = i32::from(b) - i32::from(cb);
        let dist = (dr * dr + dg * dg + db * db) as u32;
        if dist < best_dist {
            best_dist = dist;
            best_idx = idx;
        }
    };

    for (ri, &cr) in CUBE.iter().enumerate() {
        for (gi, &cg) in CUBE.iter().enumerate() {
            for (bi, &cb) in CUBE.iter().enumerate() {
                let idx = (16 + 36 * ri + 6 * gi + bi) as u8;
                consider(idx, cr, cg, cb);
            }
        }
    }
    for i in 0u8..24 {
        let gray = 8 + i * 10;
        consider(232 + i, gray, gray, gray);
    }

    best_idx
}

/// Const helper for constructing an opaque `Color32` from RGB byte literals.
const fn hex(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// Windows 11 Fluent Design semantic color tokens (matching WinUI 3 Dark & Light Mica).
#[derive(Debug, Clone, Copy)]
pub struct FluentTokens {
    /// Left navigation rail background surface.
    pub sidebar_bg: Color32,
    /// Main workspace canvas fill behind cards and content.
    pub canvas_bg: Color32,
    /// Elevated card surface (`CardBackgroundFillColorDefaultBrush`).
    pub card_bg: Color32,
    /// Hairline border stroke around cards, buttons, and inputs.
    pub card_stroke: Color32,
    /// Resting fill for standard buttons, switches, and secondary containers.
    pub subtle_bg: Color32,
    /// Hovered/selected fill for standard buttons and navigation items.
    pub subtle_hover: Color32,
    /// Neutral badge pill background fill.
    pub pill_bg: Color32,
    /// Neutral badge pill text foreground.
    pub pill_fg: Color32,
    /// Primary brand accent fill (CTA buttons, active nav pill, toggles).
    pub accent: Color32,
    /// Hovered accent fill for interactive CTA controls.
    pub accent_hover: Color32,
    /// High-contrast foreground rendered on top of [`Self::accent`].
    pub accent_fg: Color32,
    /// Accent color tuned for legibility on neutral dark/light text surfaces.
    pub accent_text: Color32,
    /// Primary body and heading text color.
    pub text_primary: Color32,
    /// Secondary descriptive and subtitle text color.
    pub text_secondary: Color32,
    /// Muted tertiary hints, disabled labels, and empty-state icons.
    pub text_tertiary: Color32,
    /// Success `InfoBar` banner fill.
    pub success_bg: Color32,
    /// Success `InfoBar` hairline border color.
    pub success_stroke: Color32,
    /// Success icon/badge accent foreground.
    pub success_fg: Color32,
    /// Informational attention pill/banner background fill.
    pub attention_bg: Color32,
    /// Informational attention pill/banner foreground color.
    pub attention_fg: Color32,
    /// Warm amber tint used for local/remote folder icons in the SCP browser.
    pub folder_icon: Color32,
    /// Subtle divider line separating sidebar and layout regions.
    pub divider: Color32,
}

impl FluentTokens {
    /// Returns the active [`FluentTokens`] palette for the current `egui::Ui` mode.
    pub fn for_ui(ui: &egui::Ui) -> Self {
        Self::from_dark_mode(ui.visuals().dark_mode)
    }

    /// Returns either the Windows 11 Dark or Light Fluent token set.
    pub fn from_dark_mode(dark: bool) -> Self {
        if dark {
            Self {
                sidebar_bg: hex(0x1c, 0x1e, 0x24),
                canvas_bg: hex(0x20, 0x22, 0x29),
                card_bg: hex(0x29, 0x2c, 0x35),
                card_stroke: hex(0x36, 0x3a, 0x46),
                subtle_bg: hex(0x2f, 0x33, 0x3d),
                subtle_hover: hex(0x37, 0x3c, 0x48),
                pill_bg: hex(0x35, 0x3a, 0x47),
                pill_fg: hex(0xd4, 0xd8, 0xe2),
                accent: hex(0x4c, 0xc2, 0xff),
                accent_hover: hex(0x63, 0xcc, 0xff),
                accent_fg: hex(0x0b, 0x13, 0x1e),
                accent_text: hex(0x60, 0xcd, 0xff),
                text_primary: hex(0xf3, 0xf5, 0xf9),
                text_secondary: hex(0xab, 0xb2, 0xc0),
                text_tertiary: hex(0x7c, 0x84, 0x94),
                success_bg: hex(0x1f, 0x33, 0x27),
                success_stroke: hex(0x2d, 0x54, 0x3b),
                success_fg: hex(0x6c, 0xcb, 0x5f),
                attention_bg: hex(0x1e, 0x2f, 0x42),
                attention_fg: hex(0x60, 0xcd, 0xff),
                folder_icon: hex(0xeb, 0xc0, 0x62),
                divider: hex(0x32, 0x36, 0x41),
            }
        } else {
            Self {
                sidebar_bg: hex(0xf3, 0xf4, 0xf8),
                canvas_bg: hex(0xf8, 0xf9, 0xfc),
                card_bg: hex(0xff, 0xff, 0xff),
                card_stroke: hex(0xe3, 0xe6, 0xed),
                subtle_bg: hex(0xee, 0xf0, 0xf5),
                subtle_hover: hex(0xe4, 0xe7, 0xf0),
                pill_bg: hex(0xeb, 0xee, 0xf5),
                pill_fg: hex(0x3b, 0x42, 0x52),
                accent: hex(0x00, 0x67, 0xc0),
                accent_hover: hex(0x19, 0x75, 0xc5),
                accent_fg: hex(0xff, 0xff, 0xff),
                accent_text: hex(0x00, 0x5a, 0x9e),
                text_primary: hex(0x18, 0x1c, 0x24),
                text_secondary: hex(0x5a, 0x62, 0x72),
                text_tertiary: hex(0x7e, 0x86, 0x96),
                success_bg: hex(0xdf, 0xf6, 0xdd),
                success_stroke: hex(0xb5, 0xe0, 0xb2),
                success_fg: hex(0x0f, 0x7b, 0x0f),
                attention_bg: hex(0xe5, 0xf1, 0xfb),
                attention_fg: hex(0x00, 0x5a, 0x9e),
                folder_icon: hex(0xd9, 0x96, 0x16),
                divider: hex(0xe4, 0xe7, 0xee),
            }
        }
    }
}

/// Connected / running / success status dot and label color.
pub const STATUS_GREEN: Color32 = Color32::from_rgb(108, 203, 95);
/// Connecting / warning / first-time TOFU verification status color.
pub const STATUS_ORANGE: Color32 = Color32::from_rgb(245, 166, 35);
/// Error / destructive action / changed host-key alert color.
pub const STATUS_RED: Color32 = Color32::from_rgb(248, 81, 73);
/// Idle / disconnected / inactive status dot color.
pub const STATUS_GRAY: Color32 = Color32::from_rgb(139, 148, 158);

/// Custom `egui::FontFamily::Name` key under which `Segoe Fluent Icons` is registered.
pub const FLUENT_ICONS_FAMILY: &str = "FluentIcons";

/// Applies authentic Windows 11 Fluent Dark or Light visuals across the entire application.
///
/// Accepts `"Light"`, `"Dark"`, or any other value (such as `"System"`) to follow
/// the operating system theme reported by `ctx.system_theme()`.
pub fn apply_app_theme(ctx: &egui::Context, theme_name: &str) {
    let dark = match theme_name {
        "Light" => false,
        "Dark" => true,
        _ => ctx.system_theme() != Some(egui::Theme::Light),
    };

    let t = FluentTokens::from_dark_mode(dark);

    let mut visuals = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.override_text_color = Some(t.text_primary);
    visuals.panel_fill = t.canvas_bg;
    visuals.window_fill = t.card_bg;
    visuals.window_stroke = Stroke::new(1.0_f32, t.card_stroke);
    visuals.window_shadow = Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 110 } else { 35 }),
    };
    visuals.popup_shadow = Shadow {
        offset: [0, 4],
        blur: 14,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 95 } else { 28 }),
    };
    visuals.faint_bg_color = t.subtle_bg;
    visuals.extreme_bg_color = if dark {
        hex(0x1b, 0x1d, 0x23)
    } else {
        hex(0xff, 0xff, 0xff)
    };
    visuals.code_bg_color = t.pill_bg;

    visuals.widgets.noninteractive.bg_fill = t.card_bg;
    visuals.widgets.noninteractive.weak_bg_fill = t.subtle_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, t.card_stroke);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = t.subtle_bg;
    visuals.widgets.inactive.weak_bg_fill = t.subtle_bg;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, t.card_stroke);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = t.subtle_hover;
    visuals.widgets.hovered.weak_bg_fill = t.subtle_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, t.accent.linear_multiply(0.65));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = t.subtle_hover;
    visuals.widgets.active.weak_bg_fill = t.subtle_hover;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, t.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

    visuals.widgets.open.bg_fill = t.subtle_hover;
    visuals.widgets.open.weak_bg_fill = t.subtle_hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, t.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, t.text_primary);
    visuals.widgets.open.corner_radius = CornerRadius::same(5);

    visuals.selection.bg_fill = t.accent;
    visuals.selection.stroke = Stroke::new(1.0_f32, t.accent_fg);
    visuals.window_corner_radius = CornerRadius::same(8);
    visuals.menu_corner_radius = CornerRadius::same(6);

    let mut style = Style {
        visuals,
        ..Default::default()
    };

    style.text_styles = [
        (TextStyle::Heading, FontId::new(24.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
        (TextStyle::Button, FontId::new(13.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(11.5, FontFamily::Proportional)),
    ]
    .into();

    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.combo_height = 240.0;
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.bar_inner_margin = 3.0;
    style.spacing.scroll.floating = true;

    ctx.set_style(style);
}

/// Configures Windows 11 typography (`Segoe UI`), `Segoe Fluent Icons` (`SegoeIcons.ttf`),
/// and the user's selected monospace terminal font (`CascadiaMono.ttf`, `consola.ttf`, etc.)
/// plus `seguisym.ttf` symbol fallback.
///
/// The monospace fallback chain is built in priority order:
/// 1. User-selected `preferred_font` (e.g. `Cascadia Code`, `JetBrains Mono`, `Fira Code`).
/// 2. `CascadiaMono.ttf` / `consola.ttf` as a guaranteed monospace backup.
/// 3. `seguisym.ttf` / `seguiemj.ttf` for Unicode symbols and glyphs absent from monospace faces.
/// 4. `egui`'s built-in default monospace fonts at the tail of the list.
pub fn configure_terminal_fonts(ctx: &egui::Context, preferred_font: &str) {
    let mut fonts = FontDefinitions::default();

    // Build platform-specific system + per-user font search directories.
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(windir) = std::env::var("WINDIR") {
            search_dirs.push(PathBuf::from(windir).join("Fonts"));
        } else {
            search_dirs.push(PathBuf::from(r"C:\Windows\Fonts"));
        }
        if let Some(local) = dirs::data_local_dir() {
            search_dirs.push(local.join("Microsoft").join("Windows").join("Fonts"));
        }
    }
    #[cfg(not(windows))]
    {
        search_dirs.push(PathBuf::from("/usr/share/fonts"));
        if let Some(home) = dirs::home_dir() {
            search_dirs.push(home.join(".local/share/fonts"));
        }
    }

    let find_font_bytes = |candidates: &[&str]| -> Option<Vec<u8>> {
        for dir in &search_dirs {
            for name in candidates {
                let p = dir.join(name);
                if p.is_file()
                    && let Ok(bytes) = std::fs::read(&p)
                {
                    return Some(bytes);
                }
            }
        }
        None
    };

    // 1. Windows 11 Segoe UI Proportional UI font (prepended ahead of egui's bundled font).
    if let Some(bytes) = find_font_bytes(&["segoeui.ttf", "SegUIVar.ttf"]) {
        fonts.font_data.insert(
            "frost_segoe_ui".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.insert(0, "frost_segoe_ui".to_owned());
        }
    }

    // 2. Windows 11 Segoe Fluent Icons font (exact glyphs used in WinUI 3 XAML;
    // falls back to `segmdl2.ttf` on Windows 10).
    if let Some(bytes) = find_font_bytes(&["SegoeIcons.ttf", "segmdl2.ttf"]) {
        fonts.font_data.insert(
            "frost_fluent_icons".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts.families.insert(
            FontFamily::Name(FLUENT_ICONS_FAMILY.into()),
            vec!["frost_fluent_icons".to_owned()],
        );
    } else {
        // Non-Windows fallback maps FluentIcons family to Proportional
        fonts.families.insert(
            FontFamily::Name(FLUENT_ICONS_FAMILY.into()),
            vec!["Ubuntu-Light".to_owned()],
        );
    }

    // 3. Monospace terminal font stack
    let primary_candidates: &[&str] = match preferred_font {
        "Cascadia Code" => &["CascadiaCode.ttf", "CascadiaMono.ttf", "consola.ttf"],
        "Consolas" => &["consola.ttf", "CascadiaMono.ttf"],
        "JetBrains Mono" => &[
            "JetBrainsMono-Regular.ttf",
            "JetBrainsMonoNerdFontMono-Regular.ttf",
            "CascadiaMono.ttf",
            "consola.ttf",
        ],
        "Fira Code" => &[
            "FiraCode-Regular.ttf",
            "FiraCodeNerdFontMono-Regular.ttf",
            "CascadiaMono.ttf",
            "consola.ttf",
        ],
        "Courier New" => &["cour.ttf", "consola.ttf", "CascadiaMono.ttf"],
        _ => &["CascadiaMono.ttf", "CascadiaCode.ttf", "consola.ttf"],
    };

    let mut inserted_mono: Vec<String> = Vec::new();

    if let Some(bytes) = find_font_bytes(primary_candidates) {
        fonts.font_data.insert(
            "frost_mono_primary".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        inserted_mono.push("frost_mono_primary".to_owned());
    }

    // Ensure Cascadia Mono / Consolas remains available as a secondary monospace fallback
    // when the user picks a third-party font with narrower Unicode coverage.
    if preferred_font != "Cascadia Mono"
        && let Some(bytes) = find_font_bytes(&["CascadiaMono.ttf", "consola.ttf"])
    {
        fonts.font_data.insert(
            "frost_mono_fallback".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        inserted_mono.push("frost_mono_fallback".to_owned());
    }

    if let Some(bytes) = find_font_bytes(&["seguisym.ttf", "seguiemj.ttf"]) {
        fonts.font_data.insert(
            "frost_symbol_fallback".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        inserted_mono.push("frost_symbol_fallback".to_owned());
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.push("frost_symbol_fallback".to_owned());
        }
    }

    // Insert in reverse order at index 0 so `inserted_mono[0]` ends up highest priority
    // ahead of egui's built-in monospace fallbacks.
    if !inserted_mono.is_empty()
        && let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace)
    {
        for name in inserted_mono.into_iter().rev() {
            mono.insert(0, name);
        }
    }

    ctx.set_fonts(fonts);
}
