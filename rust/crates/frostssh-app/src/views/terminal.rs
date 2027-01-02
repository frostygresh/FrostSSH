//! Multi-tabbed SSH Terminal page view (`TerminalPage.xaml` and
//! `SshTerminalControl.xaml` WinUI 3 counterparts).
//!
//! Renders four stacked bands:
//! 1. A Fluent `TabView`-style tab strip with per-tab connection status dots,
//!    close buttons, and a `+` quick-session launcher.
//! 2. A compact session toolbar displaying live connection status, `TERM` type,
//!    terminal dimensions (`cols×rows`), attached tunnel count, and quick actions
//!    (Disconnect/Reconnect, font zoom, Clear, Ctrl+C, Copy, Paste, Stats toggle, and SCP).
//! 3. The interactive VT100/ANSI terminal canvas, which handles keyboard input,
//!    clipboard shortcuts, resize notifications, and per-tab font zoom overrides.
//! 4. An optional MobaXterm-style bottom remote resource monitor status bar
//!    reporting live CPU, memory, swap, network RX/TX, and load-average telemetry
//!    for the active session.

use egui::{Align, Color32, CornerRadius, Frame, Layout, Margin, Rect, RichText, Sense, Stroke, Vec2};
use frostssh_core::{
    AppSettings, RemoteResourceSnapshot, ResourceMonitorStatus, SessionConnectionState,
    format_file_size,
};

use crate::app::{FrostSshApp, copy_to_clipboard, paste_from_clipboard};
use crate::modals::{ActiveModal, QuickSessionState};
use crate::theme::{
    FluentTokens, STATUS_GRAY, STATUS_GREEN, STATUS_ORANGE, STATUS_RED, TerminalPalette,
};
use crate::ui_kit::{
    badge_pill, empty_state, icon_button_sized, icon_font, icon_text, icons, standard_button,
    status_dot,
};

/// Renders the Terminal workspace including the tab strip, active session
/// toolbar, and terminal emulator canvas.
///
/// Tab switches, closures, and toolbar commands are captured into local flags
/// during UI layout and applied immediately afterward so immutable borrows of
/// `app.terminal_tabs` do not conflict with mutations.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);
    let settings = app.vault.get_settings();
    // Suppress terminal keyboard capture while any blocking modal dialog is visible.
    let has_modal = app.has_blocking_modal();

    // --- Fluent TabView Strip ---
    // Defer selection/close mutations until after iterating `app.terminal_tabs`.
    let mut close_idx: Option<usize> = None;
    let mut new_active_idx: Option<usize> = None;

    Frame::NONE
        .fill(t.sidebar_bg)
        .inner_margin(Margin {
            left: 12,
            right: 12,
            top: 8,
            bottom: 0,
        })
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (idx, tab) in app.terminal_tabs.iter().enumerate() {
                    let is_selected = idx == app.active_terminal_idx;
                    let dot_color = match tab.state {
                        SessionConnectionState::Connected => STATUS_GREEN,
                        SessionConnectionState::Connecting => STATUS_ORANGE,
                        SessionConnectionState::Error => STATUS_RED,
                        SessionConnectionState::Disconnected => STATUS_GRAY,
                    };

                    let tab_bg = if is_selected {
                        t.card_bg
                    } else {
                        t.subtle_bg.linear_multiply(0.6)
                    };
                    let tab_stroke = if is_selected {
                        Stroke::new(1.0_f32, t.card_stroke)
                    } else {
                        Stroke::NONE
                    };

                    // Round only the top corners (nw/ne) so the active tab visually merges
                    // with the session toolbar card directly below it.
                    Frame::NONE
                        .fill(tab_bg)
                        .stroke(tab_stroke)
                        .corner_radius(CornerRadius {
                            nw: 6,
                            ne: 6,
                            sw: 0,
                            se: 0,
                        })
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                status_dot(ui, dot_color, 8.0);
                                ui.label(icon_text(
                                    icons::TERMINAL,
                                    12.5,
                                    if is_selected {
                                        t.accent_text
                                    } else {
                                        t.text_secondary
                                    },
                                ));
                                let label = if tab.host.name.trim().is_empty() {
                                    tab.host.hostname.as_str()
                                } else {
                                    tab.host.name.as_str()
                                };
                                let title_resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(label).size(13.0).color(if is_selected {
                                            t.text_primary
                                        } else {
                                            t.text_secondary
                                        }),
                                    )
                                    .sense(Sense::click()),
                                );
                                if title_resp.clicked() {
                                    new_active_idx = Some(idx);
                                }

                                // Custom-painted compact close ('X') hitbox inside the tab header.
                                let (x_rect, x_resp) =
                                    ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
                                if x_resp.hovered() {
                                    ui.painter().rect_filled(x_rect, 4.0, t.subtle_hover);
                                }
                                ui.painter().text(
                                    x_rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    icons::CLOSE,
                                    icon_font(9.5),
                                    t.text_secondary,
                                );
                                if x_resp.clicked() {
                                    close_idx = Some(idx);
                                }
                            });
                        });
                }

                if icon_button_sized(ui, true, icons::ADD, 28.0, 12.0, "New SSH Session").clicked()
                {
                    app.modal = Some(ActiveModal::QuickSession(QuickSessionState::new(
                        &settings.default_terminal_type,
                    )));
                }
            });
        });

    if let Some(idx) = new_active_idx {
        app.active_terminal_idx = idx;
    }

    if let Some(idx) = close_idx {
        app.close_terminal_tab(idx);
    }

    // --- Empty State (no open tabs) ---
    if app.terminal_tabs.is_empty() {
        if empty_state(
            ui,
            icons::TERMINAL,
            "No Active Terminal Sessions",
            "Launch a session from the Hosts page or open a new SSH tab to start working.",
            Some("New SSH Session"),
        ) {
            app.modal = Some(ActiveModal::QuickSession(QuickSessionState::new(
                &settings.default_terminal_type,
            )));
        }
        return;
    }

    // Clamp active index in case a tab was closed on this or a previous frame.
    let active_idx = app
        .active_terminal_idx
        .min(app.terminal_tabs.len().saturating_sub(1));
    app.active_terminal_idx = active_idx;

    // Deferred session toolbar actions (applied after dropping the immutable `tab` borrow).
    let mut want_reconnect = false;
    let mut want_disconnect = false;
    let mut want_open_scp = false;
    let mut want_ctrl_c = false;
    let mut want_clear = false;
    let mut want_copy = false;
    let mut want_paste = false;
    let mut want_toggle_monitor = false;
    let mut font_delta: i16 = 0;

    // --- Compact WinUI 3 SshTerminalControl Session Toolbar ---
    {
        let tab = &app.terminal_tabs[active_idx];
        let (dot_color, state_label) = match tab.state {
            SessionConnectionState::Connected => (STATUS_GREEN, "Connected"),
            SessionConnectionState::Connecting => (STATUS_ORANGE, "Connecting..."),
            SessionConnectionState::Error => (STATUS_RED, "Error"),
            SessionConnectionState::Disconnected => (STATUS_GRAY, "Disconnected"),
        };

        Frame::NONE
            .fill(t.card_bg)
            .stroke(Stroke::new(1.0_f32, t.card_stroke))
            .inner_margin(Margin::symmetric(14, 7))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    status_dot(ui, dot_color, 9.0);
                    ui.label(
                        RichText::new(state_label)
                            .size(13.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    badge_pill(ui, &tab.host.terminal_type, t.pill_bg, t.pill_fg, true);
                    if settings.enable_truecolor {
                        badge_pill(ui, "24-bit", t.pill_bg, t.accent_text, true);
                    }
                    badge_pill(
                        ui,
                        &format!("{}×{}", tab.widget.cols(), tab.widget.rows()),
                        t.pill_bg,
                        t.text_secondary,
                        true,
                    );
                    if tab.widget.is_mouse_reporting() {
                        badge_pill(ui, "Mouse", t.pill_bg, t.accent_text, false);
                    }
                    if tab.attached_tunnels > 0 {
                        badge_pill(
                            ui,
                            &format!("{} tunnel(s)", tab.attached_tunnels),
                            t.success_bg,
                            t.success_fg,
                            false,
                        );
                    }
                    ui.label(
                        RichText::new(tab.host.endpoint_display())
                            .monospace()
                            .size(12.0)
                            .color(t.text_secondary),
                    );

                    // Right-aligned toolbar controls (right-to-left order: Disconnect/Reconnect
                    // sits at the far right edge, followed leftward by Zoom, Clear, Ctrl+C, Copy, Paste, SCP).
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;

                        if tab.state == SessionConnectionState::Connected
                            || tab.state == SessionConnectionState::Connecting
                        {
                            if standard_button(ui, Some(icons::STOP), "Disconnect").clicked() {
                                want_disconnect = true;
                            }
                        } else if standard_button(ui, Some(icons::REFRESH), "Reconnect").clicked() {
                            want_reconnect = true;
                        }

                        if icon_button_sized(ui, true, icons::ADD, 28.0, 12.0, "Zoom In (Ctrl++)")
                            .clicked()
                        {
                            font_delta += 1;
                        }
                        if icon_button_sized(
                            ui,
                            true,
                            icons::REMOVE,
                            28.0,
                            12.0,
                            "Zoom Out (Ctrl+-)",
                        )
                        .clicked()
                        {
                            font_delta -= 1;
                        }
                        if icon_button_sized(
                            ui,
                            true,
                            icons::DELETE,
                            28.0,
                            12.5,
                            "Clear terminal screen",
                        )
                        .clicked()
                        {
                            want_clear = true;
                        }
                        if standard_button(ui, None, "Ctrl+C")
                            .on_hover_text("Send Interrupt (Ctrl+C)")
                            .clicked()
                        {
                            want_ctrl_c = true;
                        }
                        if icon_button_sized(
                            ui,
                            true,
                            icons::COPY,
                            28.0,
                            12.5,
                            "Copy selection (Ctrl+Shift+C)",
                        )
                        .clicked()
                        {
                            want_copy = true;
                        }
                        if standard_button(ui, None, "Paste")
                            .on_hover_text("Paste clipboard (Ctrl+Shift+V or Right-Click)")
                            .clicked()
                        {
                            want_paste = true;
                        }
                        if standard_button(ui, Some(icons::TRANSFER), "SCP")
                            .on_hover_text("Open SCP File Transfer for this host")
                            .clicked()
                        {
                            want_open_scp = true;
                        }
                        let mon_resp = {
                            let fill = if settings.show_terminal_resource_monitor {
                                t.attention_bg
                            } else {
                                t.subtle_bg
                            };
                            let fg = if settings.show_terminal_resource_monitor {
                                t.accent_text
                            } else {
                                t.text_secondary
                            };
                            let stroke_color = if settings.show_terminal_resource_monitor {
                                t.accent.linear_multiply(0.55)
                            } else {
                                t.card_stroke
                            };
                            let mut job = egui::text::LayoutJob::default();
                            job.append(
                                icons::ACTIVITY,
                                0.0,
                                egui::TextFormat {
                                    font_id: icon_font(12.5),
                                    color: fg,
                                    ..Default::default()
                                },
                            );
                            job.append(
                                "  Stats",
                                0.0,
                                egui::TextFormat {
                                    font_id: egui::FontId::proportional(13.0),
                                    color: fg,
                                    ..Default::default()
                                },
                            );
                            ui.add(
                                egui::Button::new(job)
                                    .fill(fill)
                                    .stroke(Stroke::new(1.0_f32, stroke_color))
                                    .corner_radius(CornerRadius::same(5))
                                    .min_size(Vec2::new(0.0, 28.0)),
                            )
                            .on_hover_text(if settings.show_terminal_resource_monitor {
                                "Hide remote CPU / Memory / Swap / Network monitor bar"
                            } else {
                                "Show remote CPU / Memory / Swap / Network monitor bar"
                            })
                        };
                        if mon_resp.clicked() {
                            want_toggle_monitor = true;
                        }
                    });
                });
            });
    }

    // --- Apply Deferred Toolbar Actions ---
    if want_open_scp {
        let host = app.terminal_tabs[active_idx].host.clone();
        app.request_open_scp(host);
        return;
    }

    if want_disconnect {
        if let Some(ref handle) = app.terminal_tabs[active_idx].handle {
            handle.disconnect();
        }
    }

    if want_reconnect {
        app.reconnect_terminal_tab(active_idx);
    }

    if want_ctrl_c {
        if let Some(ref handle) = app.terminal_tabs[active_idx].handle {
            handle.send_input(vec![0x03]);
        }
    }

    if want_clear {
        app.terminal_tabs[active_idx].widget.clear();
    }

    if want_copy {
        if let Some(text) = app.terminal_tabs[active_idx].widget.selected_text() {
            copy_to_clipboard(&text);
            app.terminal_tabs[active_idx].widget.clear_selection();
        }
    }

    if want_paste {
        if let Some(text) = paste_from_clipboard() {
            let tab = &mut app.terminal_tabs[active_idx];
            let payload = tab.widget.format_paste(&text);
            if let Some(ref handle) = tab.handle {
                handle.send_input(payload);
            }
        }
    }

    if want_toggle_monitor {
        let next = !settings.show_terminal_resource_monitor;
        let _ = app
            .vault
            .update_settings(|s| s.show_terminal_resource_monitor = next);
    }

    let show_monitor_bar = app.vault.get_settings().show_terminal_resource_monitor;

    // --- Terminal Canvas & Optional Bottom Resource Monitor Bar ---
    let palette = TerminalPalette::by_name(&settings.terminal_theme);
    let tab = &mut app.terminal_tabs[active_idx];
    // Per-tab zoom override takes precedence over the global Settings font size.
    let effective_font = tab.font_size_override.unwrap_or(settings.font_size);

    // Reserve the bottom bar first via `TopBottomPanel::bottom(...).show_inside(ui)` so the
    // terminal canvas automatically adjusts its row count and never overlaps the status bar.
    if show_monitor_bar {
        let bar_state = tab.state;
        let bar_status = tab.resource_monitor.clone();
        let bar_endpoint = tab.host.endpoint_display();
        let bar_font_size = f32::from(settings.resource_monitor_font_size.clamp(
            AppSettings::MIN_RESOURCE_MONITOR_FONT_SIZE,
            AppSettings::MAX_RESOURCE_MONITOR_FONT_SIZE,
        ));
        let bar_height = resource_monitor_bar_height(bar_font_size);
        egui::TopBottomPanel::bottom("terminal_resource_monitor_bar")
            .resizable(false)
            .exact_height(bar_height)
            .frame(
                Frame::NONE
                    .fill(t.card_bg)
                    .stroke(Stroke::new(1.0_f32, t.card_stroke))
                    .inner_margin(Margin::symmetric(14, 6)),
            )
            .show_inside(ui, |ui| {
                render_resource_monitor_bar(
                    ui,
                    &t,
                    bar_state,
                    &bar_status,
                    &bar_endpoint,
                    bar_font_size,
                );
            });
    }

    Frame::NONE
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            let widget_out = tab.widget.show(
                ui,
                &palette,
                f32::from(effective_font),
                settings.cursor_style,
                settings.cursor_blink,
                settings.enable_truecolor,
                !has_modal,
            );

            // Forward raw keystrokes / escape sequences to the live SSH PTY channel.
            if !widget_out.input_bytes.is_empty()
                && let Some(ref handle) = tab.handle
            {
                handle.send_input(widget_out.input_bytes);
            }

            // Propagate terminal grid dimension changes to the remote PTY (window-change).
            if let Some((cols, rows)) = widget_out.resized
                && let Some(ref handle) = tab.handle
            {
                handle.resize(u32::from(cols), u32::from(rows));
            }

            if let Some(copy_text) = widget_out.copy_text {
                copy_to_clipboard(&copy_text);
            }

            if widget_out.request_paste
                && let Some(text) = paste_from_clipboard()
            {
                let payload = tab.widget.format_paste(&text);
                if let Some(ref handle) = tab.handle {
                    handle.send_input(payload);
                }
            }

            // Combine toolbar zoom button clicks and keyboard Ctrl++/Ctrl+- deltas,
            // clamping the per-tab override to the supported 9..=28 px range.
            let total_delta = font_delta + widget_out.font_size_delta;
            if total_delta != 0 {
                let next = (i32::from(effective_font) + i32::from(total_delta)).clamp(9, 28) as u16;
                tab.font_size_override = Some(next);
            }
        });
}

/// Computes the outer panel height (in logical pixels) for the bottom resource monitor status
/// bar from its configured base font size (`font_size`).
fn resource_monitor_bar_height(font_size: f32) -> f32 {
    (font_size * 1.45 + 15.0).round().max(28.0)
}

/// Renders the MobaXterm-style bottom status strip displaying live remote CPU, memory, swap,
/// network throughput, and load-average meters for the active terminal session.
///
/// All icons, proportional labels, monospace values, progress bars, and hairline dividers scale
/// proportionally with `font_size` and are painted onto the exact same horizontal midline
/// (`bar_rect.center().y`) using each font's measured cap-height ink center so mixed font
/// families (`Segoe UI`, `Cascadia Mono`, and `Segoe Fluent Icons`) align pixel-for-pixel
/// without vertical baseline drift.
fn render_resource_monitor_bar(
    ui: &mut egui::Ui,
    t: &FluentTokens,
    session_state: SessionConnectionState,
    status: &ResourceMonitorStatus,
    endpoint: &str,
    font_size: f32,
) {
    let base = font_size.clamp(
        f32::from(AppSettings::MIN_RESOURCE_MONITOR_FONT_SIZE),
        f32::from(AppSettings::MAX_RESOURCE_MONITOR_FONT_SIZE),
    );
    let min_inner_h = (resource_monitor_bar_height(base) - 12.0).max(16.0);
    let avail = ui.available_size();
    let (bar_rect, bar_resp) = ui.allocate_exact_size(
        Vec2::new(avail.x.max(120.0), avail.y.max(min_inner_h)),
        Sense::hover(),
    );
    let painter = ui.painter_at(bar_rect);
    let cy = bar_rect.center().y;
    let mut x = bar_rect.left();

    // Paint the leading activity icon vertically centered on `cy`.
    let icon_galley = painter.layout_no_wrap(
        icons::ACTIVITY.to_owned(),
        icon_font(base + 1.5),
        t.accent_text,
    );
    let icon_y = (cy - galley_ink_center_y(&icon_galley)).round();
    painter.galley(egui::Pos2::new(x, icon_y), icon_galley.clone(), t.accent_text);
    x += icon_galley.size().x + 10.0;

    let status_font = egui::FontId::proportional(base);
    let status_ref_y = font_cap_center_y(&painter, &status_font);

    if session_state != SessionConnectionState::Connected {
        let msg = match session_state {
            SessionConnectionState::Connecting => "Resource monitor: connecting...",
            SessionConnectionState::Error => "Resource monitor: session error",
            SessionConnectionState::Disconnected => "Resource monitor: disconnected",
            SessionConnectionState::Connected => unreachable!(),
        };
        paint_centered_text(&painter, x, cy, status_ref_y, msg, status_font, t.text_tertiary);
        return;
    }

    match status {
        ResourceMonitorStatus::Active(snap) => {
            let tooltip_text = format_monitor_tooltip(snap, endpoint);
            render_active_snapshot(&painter, bar_rect, x, cy, t, snap, base);
            bar_resp.on_hover_text(tooltip_text);
        }
        ResourceMonitorStatus::Unsupported => {
            paint_centered_text(
                &painter,
                x,
                cy,
                status_ref_y,
                "Resource monitor unavailable on this host (requires Linux /proc)",
                status_font,
                t.text_tertiary,
            );
        }
        ResourceMonitorStatus::Connecting | ResourceMonitorStatus::Disabled => {
            paint_centered_text(
                &painter,
                x,
                cy,
                status_ref_y,
                "Sampling remote CPU, memory, swap, and network...",
                status_font,
                t.text_tertiary,
            );
        }
    }
}

/// Renders CPU, Memory, Swap, Network RX/TX, and right-aligned Load Average on a single shared
/// horizontal midline (`cy`) inside `bar_rect`, scaled to `font_size`.
fn render_active_snapshot(
    painter: &egui::Painter,
    bar_rect: Rect,
    mut x: f32,
    cy: f32,
    t: &FluentTokens,
    snap: &RemoteResourceSnapshot,
    font_size: f32,
) {
    let label_size = (font_size - 0.5).max(9.5);
    let label_font = egui::FontId::proportional(label_size);
    let value_font = egui::FontId::monospace(font_size);
    let load_font = egui::FontId::monospace(label_size);

    let gauge_height = (font_size * 0.68).round().clamp(7.0, 14.0);
    let sep_height = (font_size * 1.1).round().clamp(11.0, 22.0);
    let cpu_bar_w = (font_size * 5.2).round();
    let mem_bar_w = (font_size * 4.9).round();
    let swap_bar_w = (font_size * 4.3).round();
    let cpu_min_val_w = (font_size * 3.7).round();

    let label_ref_y = font_cap_center_y(painter, &label_font);
    let value_ref_y = font_cap_center_y(painter, &value_font);
    let load_ref_y = font_cap_center_y(painter, &load_font);

    // 1. CPU meter (fixed minimum value width prevents horizontal jitter between 0.0% and 100.0%)
    let cpu_pct = snap.cpu_percent.unwrap_or(0.0);
    let cpu_color = meter_color(cpu_pct, t.accent);
    let cpu_text = match snap.cpu_percent {
        Some(p) => format!("{p:.1}%"),
        None => "--.-%".to_string(),
    };
    x = paint_metric_gauge(
        painter,
        x,
        cy,
        t,
        "CPU",
        &label_font,
        label_ref_y,
        cpu_pct / 100.0,
        cpu_color,
        cpu_bar_w,
        gauge_height,
        &cpu_text,
        &value_font,
        value_ref_y,
        cpu_min_val_w,
    );

    x = paint_bar_separator(painter, x, cy, sep_height, t);

    // 2. Memory meter
    let mem_pct = snap.mem_percent();
    let mem_color = meter_color(mem_pct, STATUS_GREEN);
    let mem_text = format!(
        "{} / {} ({:.0}%)",
        format_file_size(snap.mem_used_bytes),
        format_file_size(snap.mem_total_bytes),
        mem_pct
    );
    x = paint_metric_gauge(
        painter,
        x,
        cy,
        t,
        "MEM",
        &label_font,
        label_ref_y,
        mem_pct / 100.0,
        mem_color,
        mem_bar_w,
        gauge_height,
        &mem_text,
        &value_font,
        value_ref_y,
        0.0,
    );

    x = paint_bar_separator(painter, x, cy, sep_height, t);

    // 3. Swap meter
    if let Some(swap_pct) = snap.swap_percent() {
        let swap_base = Color32::from_rgb(0xA7, 0x8B, 0xFA);
        let swap_color = meter_color(swap_pct, swap_base);
        let swap_text = format!(
            "{} / {} ({:.0}%)",
            format_file_size(snap.swap_used_bytes),
            format_file_size(snap.swap_total_bytes),
            swap_pct
        );
        x = paint_metric_gauge(
            painter,
            x,
            cy,
            t,
            "SWAP",
            &label_font,
            label_ref_y,
            swap_pct / 100.0,
            swap_color,
            swap_bar_w,
            gauge_height,
            &swap_text,
            &value_font,
            value_ref_y,
            0.0,
        );
    } else {
        x += paint_centered_text(painter, x, cy, label_ref_y, "SWAP", label_font.clone(), t.text_secondary)
            + 6.0;
        x += paint_centered_text(painter, x, cy, value_ref_y, "Off", value_font.clone(), t.text_tertiary);
    }

    x = paint_bar_separator(painter, x, cy, sep_height, t);

    // 4. Network Inbound (RX) / Outbound (TX) throughput
    x += paint_centered_text(painter, x, cy, label_ref_y, "NET", label_font, t.text_secondary) + 7.0;
    let rx_text = match snap.net_rx_bytes_per_sec {
        Some(bps) => format!("↓ {}", format_net_rate(bps)),
        None => "↓ --".to_string(),
    };
    let tx_text = match snap.net_tx_bytes_per_sec {
        Some(bps) => format!("↑ {}", format_net_rate(bps)),
        None => "↑ --".to_string(),
    };
    x += paint_centered_text(painter, x, cy, value_ref_y, &rx_text, value_font.clone(), STATUS_GREEN)
        + 10.0;
    x += paint_centered_text(painter, x, cy, value_ref_y, &tx_text, value_font, t.accent_text);

    // 5. Right-aligned load averages when horizontal space permits without colliding with NET
    if let Some((m1, m5, m15)) = snap.load_average {
        let load_text = format!("Load {m1:.2} {m5:.2} {m15:.2}");
        let load_galley = painter.layout_no_wrap(load_text, load_font, t.text_secondary);
        let load_x = bar_rect.right() - load_galley.size().x;
        if load_x >= x + 16.0 {
            let load_y = (cy - load_ref_y).round();
            painter.galley(egui::Pos2::new(load_x, load_y), load_galley, t.text_secondary);
        }
    }
}

/// Computes the vertical ink center of uppercase `"0M"` for `font_id` so every string rendered
/// in that font shares an identical visual baseline aligned to `cy`.
fn font_cap_center_y(painter: &egui::Painter, font_id: &egui::FontId) -> f32 {
    let g = painter.layout_no_wrap("0M".to_owned(), font_id.clone(), Color32::TRANSPARENT);
    galley_ink_center_y(&g)
}

/// Returns the vertical center of `galley`'s painted glyph ink, falling back to `galley.rect`.
fn galley_ink_center_y(galley: &egui::Galley) -> f32 {
    if galley.mesh_bounds.is_positive() {
        galley.mesh_bounds.center().y
    } else {
        galley.rect.center().y
    }
}

/// Paints `text` left-aligned at `x` with its visual cap-height centered on `cy`, returning its width.
fn paint_centered_text(
    painter: &egui::Painter,
    x: f32,
    cy: f32,
    cap_center_y: f32,
    text: &str,
    font_id: egui::FontId,
    color: Color32,
) -> f32 {
    let galley = painter.layout_no_wrap(text.to_owned(), font_id, color);
    let width = galley.size().x;
    let y = (cy - cap_center_y).round();
    painter.galley(egui::Pos2::new(x, y), galley, color);
    width
}

/// Paints a single labeled meter (`LABEL [████░░░░] value`) centered on `cy`, returning the next `x`.
#[allow(clippy::too_many_arguments)]
fn paint_metric_gauge(
    painter: &egui::Painter,
    mut x: f32,
    cy: f32,
    t: &FluentTokens,
    label: &str,
    label_font: &egui::FontId,
    label_ref_y: f32,
    fraction: f32,
    fill_color: Color32,
    bar_width: f32,
    bar_height: f32,
    value_text: &str,
    value_font: &egui::FontId,
    value_ref_y: f32,
    min_value_width: f32,
) -> f32 {
    x += paint_centered_text(
        painter,
        x,
        cy,
        label_ref_y,
        label,
        label_font.clone(),
        t.text_secondary,
    ) + 6.0;

    let bar_rect = Rect::from_center_size(
        egui::Pos2::new(x + bar_width * 0.5, cy),
        Vec2::new(bar_width, bar_height),
    );
    painter.rect_filled(bar_rect, 3.0, t.subtle_bg);
    let clamped = fraction.clamp(0.0, 1.0);
    if clamped > 0.0 {
        let fill_w = (bar_rect.width() * clamped).max(2.0);
        let fill_rect = Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
        painter.rect_filled(fill_rect, 3.0, fill_color);
    }
    painter.rect_stroke(
        bar_rect,
        3.0,
        Stroke::new(0.75_f32, t.card_stroke),
        egui::StrokeKind::Inside,
    );
    x += bar_width + 7.0;

    let val_w = paint_centered_text(
        painter,
        x,
        cy,
        value_ref_y,
        value_text,
        value_font.clone(),
        t.text_primary,
    );
    x + val_w.max(min_value_width)
}

/// Paints a subtle vertical hairline divider centered on `cy` with balanced horizontal padding.
fn paint_bar_separator(
    painter: &egui::Painter,
    x: f32,
    cy: f32,
    sep_height: f32,
    t: &FluentTokens,
) -> f32 {
    let sep_x = (x + 11.0).round();
    let sep_rect =
        Rect::from_center_size(egui::Pos2::new(sep_x, cy), Vec2::new(1.0, sep_height));
    painter.rect_filled(sep_rect, 0.0, t.divider);
    sep_x + 12.0
}

/// Shifts a gauge's resting accent hue to warning amber at >=75% and critical red at >=90%.
fn meter_color(percent: f32, normal_color: Color32) -> Color32 {
    if percent >= 90.0 {
        STATUS_RED
    } else if percent >= 75.0 {
        STATUS_ORANGE
    } else {
        normal_color
    }
}

/// Formats a byte-per-second throughput rate concisely (e.g., `"0 B/s"`, `"14.2 KB/s"`, `"3.8 MB/s"`).
fn format_net_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", format_file_size(bytes_per_sec))
}

/// Formats a detailed multi-line hover tooltip summarizing the current remote host snapshot.
fn format_monitor_tooltip(snap: &RemoteResourceSnapshot, endpoint: &str) -> String {
    let cpu_str = match snap.cpu_percent {
        Some(p) => format!("{p:.1}%"),
        None => "sampling...".to_string(),
    };
    let swap_str = if let Some(sp) = snap.swap_percent() {
        format!(
            "{} / {} ({sp:.1}%)",
            format_file_size(snap.swap_used_bytes),
            format_file_size(snap.swap_total_bytes)
        )
    } else {
        "Not configured".to_string()
    };
    let net_str = match (snap.net_rx_bytes_per_sec, snap.net_tx_bytes_per_sec) {
        (Some(rx), Some(tx)) => format!(
            "In {}  |  Out {}",
            format_net_rate(rx),
            format_net_rate(tx)
        ),
        _ => "sampling...".to_string(),
    };
    let mut lines = vec![
        format!("Remote Resource Monitor — {endpoint}"),
        format!("CPU: {cpu_str}"),
        format!(
            "Memory: {} / {} ({:.1}%)",
            format_file_size(snap.mem_used_bytes),
            format_file_size(snap.mem_total_bytes),
            snap.mem_percent()
        ),
        format!("Swap: {swap_str}"),
        format!("Network: {net_str}"),
    ];
    if let Some((m1, m5, m15)) = snap.load_average {
        lines.push(format!("Load Average (1m / 5m / 15m): {m1:.2} / {m5:.2} / {m15:.2}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_color_shifts_at_warning_and_critical_thresholds() {
        let base = Color32::from_rgb(0x4c, 0xc2, 0xff);
        assert_eq!(meter_color(12.0, base), base);
        assert_eq!(meter_color(74.9, base), base);
        assert_eq!(meter_color(75.0, base), STATUS_ORANGE);
        assert_eq!(meter_color(89.9, base), STATUS_ORANGE);
        assert_eq!(meter_color(90.0, base), STATUS_RED);
    }

    #[test]
    fn resource_monitor_bar_renders_all_states_without_panicking() {
        let ctx = egui::Context::default();
        crate::theme::configure_terminal_fonts(&ctx, "Cascadia Mono");
        let t = FluentTokens::from_dark_mode(true);
        let snap = RemoteResourceSnapshot {
            cpu_percent: Some(34.5),
            mem_used_bytes: 2 * 1024 * 1024 * 1024,
            mem_total_bytes: 8 * 1024 * 1024 * 1024,
            swap_used_bytes: 256 * 1024 * 1024,
            swap_total_bytes: 2 * 1024 * 1024 * 1024,
            net_rx_bytes_per_sec: Some(128 * 1024),
            net_tx_bytes_per_sec: Some(32 * 1024),
            load_average: Some((0.55, 0.41, 0.30)),
        };

        let tooltip = format_monitor_tooltip(&snap, "bfrost@pi-hole:22");
        assert!(tooltip.contains("CPU: 34.5%"));
        assert!(tooltip.contains("Memory:"));
        assert!(tooltip.contains("Swap:"));
        assert!(tooltip.contains("Network: In 128.0 KB/s  |  Out 32.0 KB/s"));
        assert!(tooltip.contains("0.55 / 0.41 / 0.30"));

        let states = [
            (SessionConnectionState::Connected, ResourceMonitorStatus::Active(snap)),
            (SessionConnectionState::Connected, ResourceMonitorStatus::Connecting),
            (SessionConnectionState::Connected, ResourceMonitorStatus::Unsupported),
            (SessionConnectionState::Disconnected, ResourceMonitorStatus::Disabled),
        ];

        for (conn_state, mon_status) in states {
            for font_size in [10.0_f32, 13.0, 20.0] {
                let bar_height = resource_monitor_bar_height(font_size);
                assert!(bar_height >= 28.0);
                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(960.0, 600.0))),
                    ..Default::default()
                };
                let _ = ctx.run(raw, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::TopBottomPanel::bottom("test_resource_bar")
                            .exact_height(bar_height)
                            .show_inside(ui, |ui| {
                                render_resource_monitor_bar(
                                    ui,
                                    &t,
                                    conn_state,
                                    &mon_status,
                                    "bfrost@pi-hole:22",
                                    font_size,
                                );
                            });
                    });
                });
            }
        }
    }
}
