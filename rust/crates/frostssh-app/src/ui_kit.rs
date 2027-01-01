//! Reusable Windows 11 Fluent Design widget primitives for `egui`.
//!
//! All controls in this module read their colors dynamically from
//! [`FluentTokens::for_ui`] so they adapt seamlessly between Dark and Light modes,
//! and render vector icons using the registered `Segoe Fluent Icons` font family
//! (`FLUENT_ICONS_FAMILY`).
//!
//! Primitives include page frames/headers, elevated cards, accent and standard
//! buttons, square icon buttons, pill badges, animated toggle switches, WinUI 3
//! `Pivot` tabs, `NavigationViewItem` rows, `InfoBar` banners, and empty-state
//! placeholders.

use egui::{
    Align, Align2, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, Pos2, Rect,
    Response, RichText, Sense, Stroke, Ui, Vec2,
};

use crate::theme::{FLUENT_ICONS_FAMILY, FluentTokens};

/// Exact `Segoe Fluent Icons` Private Use Area (`U+E700..=U+F8FF`) glyph codepoints
/// matching the WinUI 3 XAML pages.
///
/// Each constant is a single PUA Unicode scalar rendered via [`icon_font`] using
/// `SegoeIcons.ttf` (Windows 11) or `segmdl2.ttf` (Windows 10).
pub mod icons {
    /// Server / network host glyph (`U+E977`).
    pub const SERVER: &str = "\u{E977}";
    /// Command prompt / terminal glyph (`U+E756`).
    pub const TERMINAL: &str = "\u{E756}";
    /// File transfer / sync folder glyph (`U+E8F1`).
    pub const TRANSFER: &str = "\u{E8F1}";
    /// Network / port-forwarding tunnel glyph (`U+E968`).
    pub const TUNNEL: &str = "\u{E968}";
    /// SSH key / permissions glyph (`U+E8D7`).
    pub const KEY: &str = "\u{E8D7}";
    /// Vault / password lock glyph (`U+E72E`).
    pub const LOCK: &str = "\u{E72E}";
    /// Settings gear glyph (`U+E713`).
    pub const SETTINGS: &str = "\u{E713}";
    /// Information circle glyph (`U+E946`).
    pub const INFO: &str = "\u{E946}";
    /// Plus / add action glyph (`U+E710`).
    pub const ADD: &str = "\u{E710}";
    /// Minus / remove action glyph (`U+E738`).
    pub const REMOVE: &str = "\u{E738}";
    /// Pencil / edit action glyph (`U+E70F`).
    pub const EDIT: &str = "\u{E70F}";
    /// Trash can / delete action glyph (`U+E74D`).
    pub const DELETE: &str = "\u{E74D}";
    /// Clipboard copy glyph (`U+E8C8`).
    pub const COPY: &str = "\u{E8C8}";
    /// Export / save-out glyph (`U+EDE1`).
    pub const EXPORT: &str = "\u{EDE1}";
    /// Import / open-in glyph (`U+E8B5`).
    pub const IMPORT: &str = "\u{E8B5}";
    /// Folder / directory glyph (`U+E8B7`).
    pub const FOLDER: &str = "\u{E8B7}";
    /// Document / file glyph (`U+E8A5`).
    pub const FILE: &str = "\u{E8A5}";
    /// New folder glyph (`U+E8F4`).
    pub const NEW_FOLDER: &str = "\u{E8F4}";
    /// Rename glyph (`U+E8AC`).
    pub const RENAME: &str = "\u{E8AC}";
    /// Up arrow / parent directory glyph (`U+E74A`).
    pub const UP: &str = "\u{E74A}";
    /// Home directory glyph (`U+E80F`).
    pub const HOME: &str = "\u{E80F}";
    /// Refresh / reload glyph (`U+E72C`).
    pub const REFRESH: &str = "\u{E72C}";
    /// Right arrow / upload direction glyph (`U+E72A`).
    pub const FORWARD: &str = "\u{E72A}";
    /// Left arrow / download direction glyph (`U+E72B`).
    pub const BACK: &str = "\u{E72B}";
    /// Local PC / workstation glyph (`U+E7F4`).
    pub const PC: &str = "\u{E7F4}";
    /// Detailed list view mode glyph (`U+E8FD`).
    pub const LIST: &str = "\u{E8FD}";
    /// Compact density view mode glyph (`U+E71D`).
    pub const COMPACT: &str = "\u{E71D}";
    /// Activity / diagnostic chart glyph (`U+E9D9`).
    pub const ACTIVITY: &str = "\u{E9D9}";
    /// Tile grid view mode glyph (`U+F0E2`).
    pub const TILES: &str = "\u{F0E2}";
    /// Search magnifying glass glyph (`U+E721`).
    pub const SEARCH: &str = "\u{E721}";
    /// Checkmark glyph (`U+E73E`).
    pub const CHECK_CIRCLE: &str = "\u{E73E}";
    /// Close / dismiss cross glyph (`U+E711`).
    pub const CLOSE: &str = "\u{E711}";
    /// Play / start tunnel glyph (`U+E768`).
    pub const PLAY: &str = "\u{E768}";
    /// Stop / halt tunnel glyph (`U+E71A`).
    pub const STOP: &str = "\u{E71A}";
}

/// Constructs an `egui::FontId` targeting the `Segoe Fluent Icons` font family at `size` points.
pub fn icon_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(FLUENT_ICONS_FAMILY.into()))
}

/// Wraps a `Segoe Fluent Icons` glyph string in a styled `RichText` for use inside labels.
pub fn icon_text(glyph: &str, size: f32, color: Color32) -> RichText {
    RichText::new(glyph).font(icon_font(size)).color(color)
}

/// Consistent WinUI 3 page padding (`24px` horizontal, `16px` vertical).
pub fn page_frame(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    Frame::NONE
        .inner_margin(Margin {
            left: 24,
            right: 24,
            top: 16,
            bottom: 16,
        })
        .show(ui, add_contents);
}

/// WinUI 3 Page Header: Large title + muted subtitle on the left, optional actions on the right.
pub fn page_header(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    right_actions: impl FnOnce(&mut Ui),
) {
    let t = FluentTokens::for_ui(ui);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                RichText::new(title)
                    .size(24.0)
                    .strong()
                    .color(t.text_primary),
            );
            ui.label(RichText::new(subtitle).size(13.0).color(t.text_secondary));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            right_actions(ui);
        });
    });
}

/// WinUI 3 `CardBackgroundFillColorDefaultBrush` elevated card with hairline stroke & 8px radius.
pub fn fluent_card<R>(ui: &mut Ui, padding: i8, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let t = FluentTokens::for_ui(ui);
    Frame::NONE
        .fill(t.card_bg)
        .stroke(Stroke::new(1.0_f32, t.card_stroke))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(padding))
        .show(ui, add_contents)
        .inner
}

/// WinUI 3 `AccentButtonStyle` primary CTA button with optional Fluent icon.
pub fn accent_button(ui: &mut Ui, icon: Option<&str>, label: &str) -> Response {
    accent_button_enabled(ui, true, icon, label)
}

/// Accent CTA button that can be rendered in an interactive or disabled state.
///
/// When `enabled` is `false`, click sensing is downgraded to hover-only and the
/// surface falls back to muted neutral fills.
pub fn accent_button_enabled(
    ui: &mut Ui,
    enabled: bool,
    icon: Option<&str>,
    label: &str,
) -> Response {
    let t = FluentTokens::for_ui(ui);
    // Measure label width upfront so the button rect fits icon + label cleanly centered.
    let text_galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::proportional(13.5),
        t.accent_fg,
    );
    let icon_w = if icon.is_some() { 18.0 } else { 0.0 };
    let pad_x = 14.0;
    let total_w = (pad_x * 2.0 + icon_w + text_galley.size().x).max(68.0);
    let height = 31.0;

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, height), sense);

    let bg = if !enabled {
        t.subtle_bg
    } else if resp.is_pointer_button_down_on() {
        t.accent.linear_multiply(0.85)
    } else if resp.hovered() {
        t.accent_hover
    } else {
        t.accent
    };
    let fg = if enabled { t.accent_fg } else { t.text_tertiary };

    ui.painter().rect_filled(rect, 5.0, bg);

    let content_w = icon_w + text_galley.size().x;
    let mut x = rect.center().x - content_w * 0.5;
    if let Some(glyph) = icon {
        ui.painter().text(
            Pos2::new(x, rect.center().y),
            Align2::LEFT_CENTER,
            glyph,
            icon_font(13.0),
            fg,
        );
        x += icon_w;
    }
    ui.painter().text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.5),
        fg,
    );

    resp
}

/// WinUI 3 standard button with optional Fluent icon.
pub fn standard_button(ui: &mut Ui, icon: Option<&str>, label: &str) -> Response {
    standard_button_enabled(ui, true, icon, label)
}

/// Standard neutral button with hairline stroke and explicit enabled/disabled state.
pub fn standard_button_enabled(
    ui: &mut Ui,
    enabled: bool,
    icon: Option<&str>,
    label: &str,
) -> Response {
    let t = FluentTokens::for_ui(ui);
    let text_galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::proportional(13.0),
        t.text_primary,
    );
    let icon_w = if icon.is_some() { 18.0 } else { 0.0 };
    let pad_x = 12.0;
    let total_w = (pad_x * 2.0 + icon_w + text_galley.size().x).max(60.0);
    let height = 30.0;

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, height), sense);

    let bg = if !enabled {
        t.subtle_bg.linear_multiply(0.6)
    } else if resp.hovered() {
        t.subtle_hover
    } else {
        t.subtle_bg
    };
    let fg = if enabled {
        t.text_primary
    } else {
        t.text_tertiary
    };

    ui.painter().rect_filled(rect, 5.0, bg);
    ui.painter().rect_stroke(
        rect,
        5.0,
        Stroke::new(1.0_f32, t.card_stroke),
        egui::StrokeKind::Inside,
    );

    let content_w = icon_w + text_galley.size().x;
    let mut x = rect.center().x - content_w * 0.5;
    if let Some(glyph) = icon {
        ui.painter().text(
            Pos2::new(x, rect.center().y),
            Align2::LEFT_CENTER,
            glyph,
            icon_font(12.5),
            fg,
        );
        x += icon_w;
    }
    ui.painter().text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.0),
        fg,
    );

    resp
}

/// Compact square Fluent icon-only button (Edit, Delete, Up, Home, Refresh, etc.).
pub fn icon_button(ui: &mut Ui, glyph: &str, tooltip: &str) -> Response {
    icon_button_sized(ui, true, glyph, 30.0, 13.0, tooltip)
}

/// Square `30x30` Fluent icon-only button that can be toggled between enabled and disabled.
pub fn icon_button_enabled(ui: &mut Ui, enabled: bool, glyph: &str, tooltip: &str) -> Response {
    icon_button_sized(ui, enabled, glyph, 30.0, 13.0, tooltip)
}

/// Square Fluent icon-only button with configurable outer box dimension, glyph font size,
/// enabled flag, and optional hover tooltip.
pub fn icon_button_sized(
    ui: &mut Ui,
    enabled: bool,
    glyph: &str,
    size: f32,
    icon_size: f32,
    tooltip: &str,
) -> Response {
    let t = FluentTokens::for_ui(ui);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(size, size), sense);

    let bg = if !enabled {
        t.subtle_bg.linear_multiply(0.55)
    } else if resp.hovered() {
        t.subtle_hover
    } else {
        t.subtle_bg
    };
    let fg = if enabled {
        t.text_primary
    } else {
        t.text_tertiary
    };

    ui.painter().rect_filled(rect, 5.0, bg);
    ui.painter().rect_stroke(
        rect,
        5.0,
        Stroke::new(1.0_f32, t.card_stroke),
        egui::StrokeKind::Inside,
    );
    ui.painter()
        .text(rect.center(), Align2::CENTER_CENTER, glyph, icon_font(icon_size), fg);

    if !tooltip.is_empty() {
        resp.on_hover_text(tooltip)
    } else {
        resp
    }
}

/// Toggleable Fluent icon button (List / Compact / Tiles switcher).
pub fn toggle_icon_button(ui: &mut Ui, selected: bool, glyph: &str, tooltip: &str) -> Response {
    let t = FluentTokens::for_ui(ui);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(32.0, 30.0), Sense::click());

    let (bg, fg, stroke_color) = if selected {
        (t.accent, t.accent_fg, t.accent)
    } else if resp.hovered() {
        (t.subtle_hover, t.text_primary, t.card_stroke)
    } else {
        (t.subtle_bg, t.text_secondary, t.card_stroke)
    };

    ui.painter().rect_filled(rect, 5.0, bg);
    ui.painter().rect_stroke(
        rect,
        5.0,
        Stroke::new(1.0_f32, stroke_color),
        egui::StrokeKind::Inside,
    );
    ui.painter()
        .text(rect.center(), Align2::CENTER_CENTER, glyph, icon_font(13.5), fg);

    resp.on_hover_text(tooltip)
}

/// Rounded accent avatar square with centered Fluent icon (used in Host List & Tile cards).
pub fn icon_avatar(ui: &mut Ui, glyph: &str, box_size: f32, icon_size: f32) {
    let t = FluentTokens::for_ui(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(box_size), Sense::hover());
    ui.painter().rect_filled(rect, 8.0, t.accent);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        glyph,
        icon_font(icon_size),
        t.accent_fg,
    );
}

/// Subtle rounded badge pill (Group, TERM type, Algorithm, Auto-start, Passphrase Protected).
pub fn badge_pill(ui: &mut Ui, text: &str, bg: Color32, fg: Color32, monospace: bool) {
    Frame::NONE
        .fill(bg)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            let mut rt = RichText::new(text).size(11.0).color(fg);
            if monospace {
                rt = rt.monospace();
            }
            ui.label(rt);
        });
}

/// Painted status indicator dot (smooth anti-aliased circle).
pub fn status_dot(ui: &mut Ui, color: Color32, diameter: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(diameter + 2.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), diameter * 0.5, color);
}

/// WinUI 3 green `InfoBar Severity="Success"` banner.
pub fn info_bar_success(ui: &mut Ui, title: &str, message: &str) {
    let t = FluentTokens::for_ui(ui);
    Frame::NONE
        .fill(t.success_bg)
        .stroke(Stroke::new(1.0_f32, t.success_stroke))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 9.0, t.success_fg);
                ui.painter().text(
                    dot_rect.center(),
                    Align2::CENTER_CENTER,
                    icons::CHECK_CIRCLE,
                    icon_font(10.5),
                    Color32::BLACK,
                );
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new(title).strong().color(t.text_primary));
                    ui.label(RichText::new(message).size(12.0).color(t.text_secondary));
                });
            });
        });
}

/// WinUI 3 pill `ToggleSwitch` control.
///
/// Mutates `on` in place when clicked and returns `true` on the frame the value changed.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool, label: &str) -> bool {
    let t = FluentTokens::for_ui(ui);
    let mut changed = false;

    ui.horizontal(|ui| {
        let desired_size = Vec2::new(40.0, 20.0);
        let (rect, resp) = ui.allocate_exact_size(desired_size, Sense::click());
        if resp.clicked() {
            *on = !*on;
            changed = true;
        }

        // Smoothly interpolate knob position (`0.0` = Off, `1.0` = On) across frames.
        let how_on = ui.ctx().animate_bool_responsive(resp.id, *on);
        let radius = rect.height() * 0.5;
        let bg = if *on {
            if resp.hovered() {
                t.accent_hover
            } else {
                t.accent
            }
        } else if resp.hovered() {
            t.subtle_hover
        } else {
            t.subtle_bg
        };
        let stroke = if *on {
            Stroke::NONE
        } else {
            Stroke::new(1.2_f32, t.text_tertiary)
        };

        ui.painter().rect_filled(rect, radius, bg);
        ui.painter()
            .rect_stroke(rect, radius, stroke, egui::StrokeKind::Inside);

        let knob_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let knob_color = if *on { t.accent_fg } else { t.text_secondary };
        ui.painter()
            .circle_filled(Pos2::new(knob_x, rect.center().y), radius - 4.0, knob_color);

        ui.add_space(4.0);
        ui.label(RichText::new(if *on { "On" } else { "Off" }).color(t.text_secondary).size(12.5));
        if !label.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(label).color(t.text_primary));
        }
    });

    changed
}

/// WinUI 3 `Pivot` header tab with bottom accent underline indicator.
pub fn pivot_tab(ui: &mut Ui, selected: bool, label: &str) -> Response {
    let t = FluentTokens::for_ui(ui);
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::proportional(15.0),
        if selected {
            t.text_primary
        } else {
            t.text_secondary
        },
    );
    let size = Vec2::new(galley.size().x + 12.0, 32.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());

    let color = if selected {
        t.text_primary
    } else if resp.hovered() {
        t.text_primary.linear_multiply(0.85)
    } else {
        t.text_secondary
    };

    ui.painter().text(
        Pos2::new(rect.center().x, rect.center().y - 2.0),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(15.0),
        color,
    );

    if selected {
        let bar = Rect::from_min_max(
            Pos2::new(rect.left() + 4.0, rect.bottom() - 3.0),
            Pos2::new(rect.right() - 4.0, rect.bottom()),
        );
        ui.painter().rect_filled(bar, 1.5, t.accent);
    }

    resp
}

/// WinUI 3 `NavigationViewItem` with left 3px accent selection indicator bar and optional InfoBadge.
pub fn nav_item(
    ui: &mut Ui,
    selected: bool,
    glyph: &str,
    label: &str,
    badge_count: Option<usize>,
) -> Response {
    let t = FluentTokens::for_ui(ui);
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 36.0), Sense::click());

    let bg = if selected {
        t.subtle_hover
    } else if resp.hovered() {
        t.subtle_bg
    } else {
        Color32::TRANSPARENT
    };

    if bg != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, 6.0, bg);
    }

    // Left 3px Windows 11 active pill indicator
    if selected {
        let pill = Rect::from_min_max(
            Pos2::new(rect.left() + 2.0, rect.top() + 9.0),
            Pos2::new(rect.left() + 5.0, rect.bottom() - 9.0),
        );
        ui.painter().rect_filled(pill, 1.5, t.accent);
    }

    let fg = if selected {
        t.text_primary
    } else {
        t.text_secondary
    };
    let icon_fg = if selected { t.accent_text } else { t.text_secondary };

    ui.painter().text(
        Pos2::new(rect.left() + 18.0, rect.center().y),
        Align2::CENTER_CENTER,
        glyph,
        icon_font(15.0),
        icon_fg,
    );

    ui.painter().text(
        Pos2::new(rect.left() + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.5),
        fg,
    );

    if let Some(count) = badge_count {
        let badge_text = count.to_string();
        let badge_w = (badge_text.len() as f32 * 7.0 + 10.0).max(20.0);
        let badge_rect = Rect::from_center_size(
            Pos2::new(rect.right() - badge_w * 0.5 - 8.0, rect.center().y),
            Vec2::new(badge_w, 18.0),
        );
        ui.painter().rect_filled(badge_rect, 9.0, t.accent);
        ui.painter().text(
            badge_rect.center(),
            Align2::CENTER_CENTER,
            badge_text,
            FontId::proportional(11.0),
            t.accent_fg,
        );
    }

    resp
}

/// Centered WinUI 3 empty state panel with muted icon, title, subtitle, and optional CTA button.
///
/// Returns `true` if `cta_label` was provided and the user clicked the button this frame.
pub fn empty_state(
    ui: &mut Ui,
    glyph: &str,
    title: &str,
    description: &str,
    cta_label: Option<&str>,
) -> bool {
    let t = FluentTokens::for_ui(ui);
    let mut clicked = false;

    ui.vertical_centered(|ui| {
        ui.add_space(48.0);
        ui.label(icon_text(glyph, 40.0, t.text_tertiary));
        ui.add_space(8.0);
        ui.label(RichText::new(title).size(18.0).strong().color(t.text_primary));
        ui.add_space(4.0);
        ui.add_sized(
            [420.0, 0.0],
            egui::Label::new(RichText::new(description).color(t.text_secondary)).wrap(),
        );
        if let Some(cta) = cta_label {
            ui.add_space(12.0);
            if accent_button(ui, Some(icons::ADD), cta).clicked() {
                clicked = true;
            }
        }
    });

    clicked
}

/// Stacked WinUI 3 field label above an input widget.
pub fn labeled_field(ui: &mut Ui, label: &str, add_widget: impl FnOnce(&mut Ui)) {
    let t = FluentTokens::for_ui(ui);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.label(RichText::new(label).size(12.0).color(t.text_secondary));
        add_widget(ui);
    });
}
