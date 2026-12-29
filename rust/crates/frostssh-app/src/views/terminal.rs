use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Vec2};
use frostssh_core::SessionConnectionState;

use crate::app::{FrostSshApp, copy_to_clipboard, paste_from_clipboard};
use crate::modals::{ActiveModal, QuickSessionState};
use crate::theme::{
    FluentTokens, STATUS_GRAY, STATUS_GREEN, STATUS_ORANGE, STATUS_RED, TerminalPalette,
};
use crate::ui_kit::{
    badge_pill, empty_state, icon_button_sized, icon_font, icon_text, icons, standard_button,
    status_dot,
};

pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);
    let settings = app.vault.get_settings();
    let has_modal = app.has_blocking_modal();

    // --- Fluent TabView Strip ---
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

    let active_idx = app
        .active_terminal_idx
        .min(app.terminal_tabs.len().saturating_sub(1));
    app.active_terminal_idx = active_idx;

    let mut want_reconnect = false;
    let mut want_disconnect = false;
    let mut want_open_scp = false;
    let mut want_ctrl_c = false;
    let mut want_clear = false;
    let mut want_copy = false;
    let mut want_paste = false;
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
                    badge_pill(
                        ui,
                        &format!("{}×{}", tab.widget.cols(), tab.widget.rows()),
                        t.pill_bg,
                        t.text_secondary,
                        true,
                    );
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
                    });
                });
            });
    }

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
        if let Some(text) = paste_from_clipboard()
            && let Some(ref handle) = app.terminal_tabs[active_idx].handle
        {
            handle.send_input(text.into_bytes());
        }
    }

    // --- Terminal Canvas ---
    let palette = TerminalPalette::by_name(&settings.terminal_theme);
    let tab = &mut app.terminal_tabs[active_idx];
    let effective_font = tab.font_size_override.unwrap_or(settings.font_size);

    Frame::NONE
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            let widget_out = tab.widget.show(
                ui,
                &palette,
                f32::from(effective_font),
                settings.cursor_style,
                settings.cursor_blink,
                !has_modal,
            );

            if !widget_out.input_bytes.is_empty()
                && let Some(ref handle) = tab.handle
            {
                handle.send_input(widget_out.input_bytes);
            }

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
                && let Some(ref handle) = tab.handle
            {
                handle.send_input(text.into_bytes());
            }

            let total_delta = font_delta + widget_out.font_size_delta;
            if total_delta != 0 {
                let next = (i32::from(effective_font) + i32::from(total_delta)).clamp(9, 28) as u16;
                tab.font_size_override = Some(next);
            }
        });
}
