//! SSH Tunnels page view (`TunnelsPage.xaml` WinUI 3 counterpart).
//!
//! Manages optional SSH port-forwarding definitions—Local (`-L`), Remote (`-R`),
//! and Dynamic SOCKS5 (`-D`)—with per-tunnel Start/Stop lifecycle controls,
//! auto-start badges, bind-endpoint clipboard copy, a global `Stop All` button,
//! and a live scrolling activity log pinned to the bottom of the page.

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke};
use frostssh_core::{TunnelProfile, TunnelRunState};

use crate::app::{FrostSshApp, copy_to_clipboard};
use crate::modals::{ActiveModal, ConfirmAction, TunnelEditorState};
use crate::theme::{FluentTokens, STATUS_GRAY, STATUS_GREEN, STATUS_ORANGE, STATUS_RED};
use crate::ui_kit::{
    accent_button, badge_pill, empty_state, fluent_card, icon_button, icons, page_frame,
    page_header, standard_button, standard_button_enabled, status_dot,
};

/// Renders the SSH Tunnels page, splitting vertical space between the scrollable
/// tunnel list and the bottom activity log panel.
///
/// Row actions (`want_add_tunnel`, `toggle_tunnel`, `edit_tunnel`, `delete_tunnel`)
/// are deferred until after the page frame renders so vault and modal mutations
/// occur cleanly outside the list iteration.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);
    let hosts = app.vault.get_hosts();
    let tunnels = app.vault.get_tunnels();
    let active_count = app.tunnel_manager.active_count();

    // Deferred actions collected from header/row controls.
    let mut want_add_tunnel = false;
    let mut toggle_tunnel: Option<TunnelProfile> = None;
    let mut edit_tunnel: Option<TunnelProfile> = None;
    let mut delete_tunnel: Option<TunnelProfile> = None;

    page_frame(ui, |ui| {
        // --- Page Header (New Tunnel & Stop All) ---
        page_header(
            ui,
            "SSH Tunnels",
            "Optional port forwarding: Local (-L), Remote (-R), and Dynamic SOCKS5 (-D) tunnels.",
            |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if accent_button(ui, Some(icons::ADD), "New Tunnel").clicked() {
                    want_add_tunnel = true;
                }
                if standard_button_enabled(ui, active_count > 0, Some(icons::STOP), "Stop All")
                    .clicked()
                {
                    let mgr = app.tunnel_manager.clone();
                    app.rt.spawn(async move {
                        mgr.stop_all().await;
                    });
                }
            },
        );

        ui.add_space(14.0);

        // --- Tunnel List Region ---
        // Reserve a fixed 172 px footer for the Tunnel Activity Log card so the
        // upper tunnel list scrolls cleanly without pushing the log off-screen.
        let log_card_h = 172.0_f32;
        let list_height = (ui.available_height() - log_card_h - 14.0).max(160.0);

        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), list_height),
            Layout::top_down(Align::Min),
            |ui| {
                if tunnels.is_empty() {
                    if empty_state(
                        ui,
                        icons::TUNNEL,
                        "No SSH tunnels configured",
                        "Tunnels are optional. Create a Local (-L), Remote (-R), or Dynamic SOCKS5 (-D) tunnel to securely forward ports through any saved SSH host.",
                        Some("Create Tunnel"),
                    ) {
                        want_add_tunnel = true;
                    }
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("tunnels_list_scroll")
                        .max_height(list_height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for tun in &tunnels {
                                let status = app.tunnel_manager.get_status(tun.id);
                                let host = hosts.iter().find(|h| h.id == tun.host_profile_id);
                                let host_display = host
                                    .map(|h| format!("via {} ({})", h.name, h.endpoint_display()))
                                    .unwrap_or_else(|| "via (missing host)".to_string());

                                let (dot_color, status_text) = match status.state {
                                    TunnelRunState::Running => (STATUS_GREEN, "Running".to_string()),
                                    TunnelRunState::Starting => {
                                        (STATUS_ORANGE, "Starting...".to_string())
                                    }
                                    TunnelRunState::Error => (
                                        STATUS_RED,
                                        format!(
                                            "Error: {}",
                                            status.message.as_deref().unwrap_or("Failed")
                                        ),
                                    ),
                                    TunnelRunState::Stopped => (STATUS_GRAY, "Stopped".to_string()),
                                };

                                Frame::NONE
                                    .fill(t.card_bg)
                                    .stroke(Stroke::new(1.0_f32, t.card_stroke))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(16, 12))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 12.0;
                                            status_dot(ui, dot_color, 11.0);

                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 4.0;
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 8.0;
                                                    ui.label(
                                                        RichText::new(&tun.name)
                                                            .size(15.0)
                                                            .strong()
                                                            .color(t.text_primary),
                                                    );
                                                    badge_pill(
                                                        ui,
                                                        tun.tunnel_type.short_label(),
                                                        t.pill_bg,
                                                        t.pill_fg,
                                                        false,
                                                    );
                                                    if tun.auto_start_with_host {
                                                        badge_pill(
                                                            ui,
                                                            "Auto-start with host",
                                                            t.attention_bg,
                                                            t.attention_fg,
                                                            false,
                                                        );
                                                    }
                                                    ui.label(
                                                        RichText::new(&status_text)
                                                            .size(12.0)
                                                            .color(t.text_secondary),
                                                    );
                                                });
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 12.0;
                                                    ui.label(
                                                        RichText::new(tun.route_summary())
                                                            .monospace()
                                                            .size(12.0)
                                                            .color(t.text_primary),
                                                    );
                                                    ui.label(
                                                        RichText::new(host_display)
                                                            .size(12.0)
                                                            .color(t.text_secondary),
                                                    );
                                                });
                                            });

                                            // Right-aligned row controls (Start/Stop is disabled while Starting).
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    if icon_button(
                                                        ui,
                                                        icons::DELETE,
                                                        "Delete Tunnel",
                                                    )
                                                    .clicked()
                                                    {
                                                        delete_tunnel = Some(tun.clone());
                                                    }
                                                    if icon_button(ui, icons::EDIT, "Edit Tunnel")
                                                        .clicked()
                                                    {
                                                        edit_tunnel = Some(tun.clone());
                                                    }
                                                    if icon_button(
                                                        ui,
                                                        icons::COPY,
                                                        "Copy local bind endpoint",
                                                    )
                                                    .clicked()
                                                    {
                                                        copy_to_clipboard(&format!(
                                                            "{}:{}",
                                                            tun.local_bind_address, tun.local_port
                                                        ));
                                                    }
                                                    let (btn_icon, btn_label) =
                                                        if status.state == TunnelRunState::Running {
                                                            (icons::STOP, "Stop")
                                                        } else {
                                                            (icons::PLAY, "Start")
                                                        };
                                                    if standard_button_enabled(
                                                        ui,
                                                        status.state != TunnelRunState::Starting,
                                                        Some(btn_icon),
                                                        btn_label,
                                                    )
                                                    .clicked()
                                                    {
                                                        toggle_tunnel = Some(tun.clone());
                                                    }
                                                },
                                            );
                                        });
                                    });
                                ui.add_space(6.0);
                            }
                        });
                }
            },
        );

        ui.add_space(12.0);

        // --- Tunnel Activity Log Card ---
        // Lock min/max height to match the `log_card_h` budget reserved above and
        // keep the inner ScrollArea stuck to the newest log lines at the bottom.
        fluent_card(ui, 12, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height((log_card_h - 24.0).max(110.0));
            ui.set_max_height((log_card_h - 24.0).max(110.0));

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Tunnel Activity Log")
                        .size(13.5)
                        .strong()
                        .color(t.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if standard_button(ui, None, "Clear").clicked() {
                        app.tunnel_manager.clear_logs();
                    }
                });
            });

            ui.add_space(6.0);
            let logs = app.tunnel_manager.get_logs();
            Frame::NONE
                .fill(ui.visuals().extreme_bg_color)
                .stroke(Stroke::new(1.0_f32, t.card_stroke))
                .corner_radius(CornerRadius::same(5))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("tunnel_log_scroll")
                        .stick_to_bottom(true)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if logs.is_empty() {
                                ui.label(
                                    RichText::new("No tunnel activity yet.")
                                        .size(12.0)
                                        .color(t.text_tertiary),
                                );
                            } else {
                                for line in &logs {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .size(12.0)
                                            .color(t.text_secondary),
                                    );
                                }
                            }
                        });
                });
        });
    });

    // --- Apply Deferred Actions ---
    // Require at least one saved host before opening the tunnel editor modal.
    if want_add_tunnel {
        if let Some(first_host) = hosts.first() {
            app.modal = Some(ActiveModal::TunnelEditor(TunnelEditorState::from_existing(
                None,
                first_host.id,
            )));
        } else {
            app.show_message(
                "No Saved Hosts",
                "Create at least one saved SSH host on the Hosts page before adding a tunnel.",
            );
        }
    }

    if let Some(t) = toggle_tunnel {
        app.toggle_tunnel(t);
    }
    if let Some(t) = edit_tunnel {
        app.modal = Some(ActiveModal::TunnelEditor(TunnelEditorState::from_existing(
            Some(&t),
            t.host_profile_id,
        )));
    }
    if let Some(t) = delete_tunnel {
        app.modal = Some(ActiveModal::Confirm {
            title: "Delete Tunnel".to_string(),
            body: format!("Stop and delete tunnel '{}'?", t.name),
            confirm_label: "Delete".to_string(),
            action: ConfirmAction::DeleteTunnel(t.id),
        });
    }
}
