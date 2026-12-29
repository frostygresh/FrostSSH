//! Hosts page view (`HostsPage.xaml` WinUI 3 counterpart).
//!
//! Provides a top Quick Connect bar for ad-hoc SSH sessions, a live search box
//! paired with a persisted view-mode switcher (List, Compact, and responsive
//! Tiles), and saved host profile cards with Terminal, SCP, Edit, and Delete
//! actions (plus double-click-to-connect in List and Compact modes).

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Vec2};
use frostssh_core::{AuthMethodType, HostProfile, HostsViewMode, TerminalTypeCatalog};
use uuid::Uuid;

use crate::app::FrostSshApp;
use crate::modals::{ActiveModal, ConfirmAction, HostEditorState};
use crate::theme::FluentTokens;
use crate::ui_kit::{
    accent_button, badge_pill, empty_state, fluent_card, icon_avatar, icon_button,
    icon_button_sized, icon_text, icons, labeled_field, page_frame, page_header, standard_button,
    toggle_icon_button,
};

/// Renders the Hosts page, including Quick Connect, search/view-mode controls,
/// and the saved SSH hosts gallery.
///
/// User actions triggered inside host cards are collected into local deferred
/// options (`action_terminal`, `action_scp`, `action_edit`, `action_delete`)
/// and applied after the gallery finishes rendering to keep `app` borrows clean.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);
    // Snapshot vault collections once per frame to avoid repeated lock acquisition while rendering.
    let settings = app.vault.get_settings();
    let hosts = app.vault.get_hosts();
    let creds = app.vault.get_credentials();
    let keys = app.vault.get_ssh_keys();

    let mut open_new_host = false;

    page_frame(ui, |ui| {
        // --- Page Header ---
        page_header(
            ui,
            "Hosts",
            "Connect quickly or manage saved SSH servers, credentials, and terminal profiles.",
            |ui| {
                if accent_button(ui, Some(icons::ADD), "New Host").clicked() {
                    open_new_host = true;
                }
            },
        );

        ui.add_space(14.0);

        // --- Quick Connect Card ---
        fluent_card(ui, 16, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Quick Connect")
                    .size(14.5)
                    .strong()
                    .color(t.text_primary),
            );
            ui.add_space(8.0);

            // Split remaining horizontal width proportionally (62% host, 38% username)
            // after reserving fixed slots for Port, Terminal Type, Connect button, and gaps.
            let avail = ui.available_width();
            let port_w = 78.0_f32;
            let term_w = 160.0_f32;
            let btn_w = 104.0_f32;
            let gaps = 40.0_f32;
            let rem = (avail - port_w - term_w - btn_w - gaps).max(200.0);
            let host_w = (rem * 0.62).floor();
            let user_w = (rem - host_w).floor().max(90.0);

            let mut trigger_quick_connect = false;

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;

                labeled_field(ui, "Hostname / IP", |ui| {
                    let resp = ui.add_sized(
                        [host_w, 30.0],
                        egui::TextEdit::singleline(&mut app.quick_host)
                            .hint_text("192.168.1.10 or server.example.com")
                            .vertical_align(Align::Center),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_quick_connect = true;
                    }
                });

                labeled_field(ui, "Port", |ui| {
                    ui.add_sized(
                        [port_w, 30.0],
                        egui::DragValue::new(&mut app.quick_port).range(1..=65535),
                    );
                });

                labeled_field(ui, "Username", |ui| {
                    let resp = ui.add_sized(
                        [user_w, 30.0],
                        egui::TextEdit::singleline(&mut app.quick_user)
                            .hint_text("root")
                            .vertical_align(Align::Center),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_quick_connect = true;
                    }
                });

                labeled_field(ui, "Terminal Type", |ui| {
                    egui::ComboBox::from_id_salt("quick_term_combo")
                        .selected_text(&app.quick_term)
                        .width(term_w)
                        .height(220.0)
                        .show_ui(ui, |ui| {
                            for opt in TerminalTypeCatalog::COMMON_TYPES {
                                ui.selectable_value(
                                    &mut app.quick_term,
                                    opt.term_name.to_string(),
                                    opt.term_name,
                                );
                            }
                        });
                });

                // Blank label aligns the Connect button vertically with the labeled inputs.
                labeled_field(ui, " ", |ui| {
                    if accent_button(ui, Some(icons::TERMINAL), "Connect").clicked() {
                        trigger_quick_connect = true;
                    }
                });
            });

            // Build an unsaved ad-hoc HostProfile (Uuid::nil()) defaulting username to "root".
            if trigger_quick_connect {
                let hostname = app.quick_host.trim().to_string();
                if hostname.is_empty() {
                    app.show_message("Quick Connect", "Please enter a hostname or IP address.");
                } else {
                    let username = if app.quick_user.trim().is_empty() {
                        "root".to_string()
                    } else {
                        app.quick_user.trim().to_string()
                    };
                    let ad_hoc = HostProfile {
                        id: Uuid::nil(),
                        name: hostname.clone(),
                        hostname,
                        port: app.quick_port,
                        username,
                        auth_method: AuthMethodType::Interactive,
                        terminal_type: app.quick_term.clone(),
                        keep_alive_seconds: settings.default_keep_alive_seconds,
                        ..Default::default()
                    };
                    app.request_open_terminal(ad_hoc);
                }
            }
        });

        ui.add_space(14.0);

        // Case-insensitive substring filter across name, hostname, username, and group.
        let query = app.hosts_search.trim().to_lowercase();
        let filtered: Vec<&HostProfile> = hosts
            .iter()
            .filter(|h| {
                query.is_empty()
                    || h.name.to_lowercase().contains(&query)
                    || h.hostname.to_lowercase().contains(&query)
                    || h.username.to_lowercase().contains(&query)
                    || h.group.to_lowercase().contains(&query)
            })
            .collect();

        // --- Search, Count & View Mode Bar ---
        let mut new_view_mode: Option<HostsViewMode> = None;
        let current_mode = settings.hosts_view_mode;

        ui.horizontal(|ui| {
            // Custom Fluent-styled search box with leading icon and inline clear button.
            let search_w = (ui.available_width() - 190.0).max(180.0);
            Frame::NONE
                .fill(ui.visuals().extreme_bg_color)
                .stroke(Stroke::new(1.0_f32, t.card_stroke))
                .corner_radius(CornerRadius::same(5))
                .inner_margin(Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(icon_text(icons::SEARCH, 13.0, t.text_tertiary));
                        ui.add_sized(
                            [search_w - 36.0, 22.0],
                            egui::TextEdit::singleline(&mut app.hosts_search)
                                .frame(false)
                                .hint_text("Search hosts by name, hostname, user, or group..."),
                        );
                        if !app.hosts_search.is_empty()
                            && ui
                                .add(
                                    egui::Button::new(icon_text(
                                        icons::CLOSE,
                                        10.0,
                                        t.text_secondary,
                                    ))
                                    .frame(false),
                                )
                                .clicked()
                        {
                            app.hosts_search.clear();
                        }
                    });
                });

            // Right-to-left layout renders the toggle buttons in reverse visual order:
            // [count] [List] [Compact] [Tiles].
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if toggle_icon_button(ui, current_mode == HostsViewMode::Tiles, icons::TILES, "Tile view")
                    .clicked()
                {
                    new_view_mode = Some(HostsViewMode::Tiles);
                }
                if toggle_icon_button(
                    ui,
                    current_mode == HostsViewMode::Compact,
                    icons::COMPACT,
                    "Compact list view",
                )
                .clicked()
                {
                    new_view_mode = Some(HostsViewMode::Compact);
                }
                if toggle_icon_button(ui, current_mode == HostsViewMode::List, icons::LIST, "List view")
                    .clicked()
                {
                    new_view_mode = Some(HostsViewMode::List);
                }
                ui.add_space(8.0);
                let count_text = if filtered.len() == 1 {
                    "1 host".to_string()
                } else {
                    format!("{} hosts", filtered.len())
                };
                ui.label(RichText::new(count_text).size(12.5).color(t.text_secondary));
            });
        });

        // Persist the newly selected List/Compact/Tiles mode immediately to the vault.
        if let Some(mode) = new_view_mode {
            let _ = app.vault.update_settings(|s| s.hosts_view_mode = mode);
        }

        ui.add_space(10.0);

        // --- Empty State (no saved hosts) ---
        if hosts.is_empty() {
            if empty_state(
                ui,
                icons::SERVER,
                "No saved SSH hosts yet",
                "Use Quick Connect above or save a host profile with stored keys, passwords, terminal type, and optional tunnels.",
                Some("Add Your First Host"),
            ) {
                open_new_host = true;
            }
            return;
        }

        // Deferred row/card actions applied after the scroll gallery finishes rendering.
        let mut action_terminal: Option<HostProfile> = None;
        let mut action_scp: Option<HostProfile> = None;
        let mut action_edit: Option<HostProfile> = None;
        let mut action_delete: Option<HostProfile> = None;

        // Resolves each host's auth method and linked key/credential UUID into a short label.
        let build_auth_summary = |h: &HostProfile| -> String {
            match h.auth_method {
                AuthMethodType::PrivateKey => match h.ssh_key_id {
                    Some(kid) => {
                        let name = keys
                            .iter()
                            .find(|k| k.id == kid)
                            .map(|k| k.name.as_str())
                            .unwrap_or("(missing)");
                        format!("Key: {name}")
                    }
                    None => "Key (unset)".to_string(),
                },
                AuthMethodType::Password => match h.credential_id {
                    Some(cid) => {
                        let name = creds
                            .iter()
                            .find(|c| c.id == cid)
                            .map(|c| c.name.as_str())
                            .unwrap_or("(missing)");
                        format!("Password: {name}")
                    }
                    None => "Password (prompt)".to_string(),
                },
                AuthMethodType::Interactive => "Interactive prompt".to_string(),
            }
        };

        let view_mode = settings.hosts_view_mode;

        egui::ScrollArea::vertical()
            .id_salt("hosts_gallery_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| match view_mode {
                // --- Standard List View (matches HostsPage.xaml ListView) ---
                HostsViewMode::List => {
                    for h in &filtered {
                        let auth = build_auth_summary(h);
                        let tunnel_count = app.vault.get_tunnels_for_host(h.id).len();
                        let tunnel_text = match tunnel_count {
                            0 => String::new(),
                            1 => "•  1 tunnel".to_string(),
                            n => format!("•  {n} tunnels"),
                        };

                        let card_resp = Frame::NONE
                            .fill(t.card_bg)
                            .stroke(Stroke::new(1.0_f32, t.card_stroke))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(16, 12))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 14.0;
                                    icon_avatar(ui, icons::SERVER, 40.0, 18.0);

                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 8.0;
                                            ui.label(
                                                RichText::new(&h.name)
                                                    .size(15.0)
                                                    .strong()
                                                    .color(t.text_primary),
                                            );
                                            badge_pill(ui, &h.group, t.pill_bg, t.pill_fg, false);
                                            badge_pill(
                                                ui,
                                                &h.terminal_type,
                                                t.pill_bg,
                                                t.pill_fg,
                                                true,
                                            );
                                        });
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 12.0;
                                            ui.label(
                                                RichText::new(h.endpoint_display())
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(t.text_secondary),
                                            );
                                            ui.label(
                                                RichText::new(auth)
                                                    .size(12.0)
                                                    .color(t.text_secondary),
                                            );
                                            if !tunnel_text.is_empty() {
                                                ui.label(
                                                    RichText::new(tunnel_text)
                                                        .size(12.0)
                                                        .color(t.accent_text),
                                                );
                                            }
                                        });
                                    });

                                    // Right-aligned row actions (visually ordered: Terminal, SCP, Edit, Delete).
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        if icon_button(ui, icons::DELETE, "Delete Host").clicked() {
                                            action_delete = Some((*h).clone());
                                        }
                                        if icon_button(ui, icons::EDIT, "Edit Host").clicked() {
                                            action_edit = Some((*h).clone());
                                        }
                                        if standard_button(ui, Some(icons::TRANSFER), "SCP")
                                            .on_hover_text("Open SCP File Transfer")
                                            .clicked()
                                        {
                                            action_scp = Some((*h).clone());
                                        }
                                        if accent_button(ui, Some(icons::TERMINAL), "Terminal")
                                            .on_hover_text("Open SSH Terminal")
                                            .clicked()
                                        {
                                            action_terminal = Some((*h).clone());
                                        }
                                    });
                                });
                            })
                            .response;

                        if card_resp.interact(Sense::click()).double_clicked() {
                            action_terminal = Some((*h).clone());
                        }
                        ui.add_space(6.0);
                    }
                }

                // --- Compact List View ---
                HostsViewMode::Compact => {
                    for h in &filtered {
                        let card_resp = Frame::NONE
                            .fill(t.card_bg)
                            .stroke(Stroke::new(1.0_f32, t.card_stroke))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(12, 6))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    ui.label(icon_text(icons::SERVER, 14.0, t.accent_text));
                                    // Fixed-width truncated columns keep name, endpoint, and badges
                                    // vertically aligned across compact rows.
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(180.0, 22.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&h.name)
                                                        .size(13.5)
                                                        .strong()
                                                        .color(t.text_primary),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(220.0, 22.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(h.endpoint_display())
                                                        .monospace()
                                                        .size(12.0)
                                                        .color(t.text_secondary),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );

                                    badge_pill(ui, &h.group, t.pill_bg, t.pill_fg, false);
                                    badge_pill(ui, &h.terminal_type, t.pill_bg, t.pill_fg, true);

                                    // Right-aligned compact icon actions (Terminal, SCP, Edit, Delete).
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        if icon_button_sized(
                                            ui,
                                            true,
                                            icons::DELETE,
                                            26.0,
                                            12.0,
                                            "Delete Host",
                                        )
                                        .clicked()
                                        {
                                            action_delete = Some((*h).clone());
                                        }
                                        if icon_button_sized(
                                            ui,
                                            true,
                                            icons::EDIT,
                                            26.0,
                                            12.0,
                                            "Edit Host",
                                        )
                                        .clicked()
                                        {
                                            action_edit = Some((*h).clone());
                                        }
                                        if icon_button_sized(
                                            ui,
                                            true,
                                            icons::TRANSFER,
                                            26.0,
                                            12.0,
                                            "Open SCP File Transfer",
                                        )
                                        .clicked()
                                        {
                                            action_scp = Some((*h).clone());
                                        }
                                        // Accent mini Terminal button
                                        let (rect, resp) =
                                            ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
                                        let bg = if resp.hovered() {
                                            t.accent_hover
                                        } else {
                                            t.accent
                                        };
                                        ui.painter().rect_filled(rect, 5.0, bg);
                                        ui.painter().text(
                                            rect.center(),
                                            egui::Align2::CENTER_CENTER,
                                            icons::TERMINAL,
                                            crate::ui_kit::icon_font(12.0),
                                            t.accent_fg,
                                        );
                                        if resp.on_hover_text("Open SSH Terminal").clicked() {
                                            action_terminal = Some((*h).clone());
                                        }
                                    });
                                });
                            })
                            .response;

                        if card_resp.interact(Sense::click()).double_clicked() {
                            action_terminal = Some((*h).clone());
                        }
                        ui.add_space(4.0);
                    }
                }

                // --- Responsive Tile View (matches HostsPage.xaml GridView) ---
                HostsViewMode::Tiles => {
                    // Compute how many 286 px tiles fit across the available width (at least 1).
                    let avail_w = ui.available_width();
                    let tile_w = 286.0_f32;
                    let cols = ((avail_w / (tile_w + 10.0)).floor() as usize).max(1);

                    egui::Grid::new("hosts_tiles_grid")
                        .spacing([12.0, 12.0])
                        .show(ui, |ui| {
                            for (idx, h) in filtered.iter().enumerate() {
                                let auth = build_auth_summary(h);
                                Frame::NONE
                                    .fill(t.card_bg)
                                    .stroke(Stroke::new(1.0_f32, t.card_stroke))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::same(14))
                                    .show(ui, |ui| {
                                        // Lock both min and max width (tile_w minus 2*14 px padding)
                                        // so every grid cell maintains identical width regardless of text length.
                                        let inner = tile_w - 28.0;
                                        ui.set_min_width(inner);
                                        ui.set_max_width(inner);

                                        // Top row: avatar + name + badges
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 10.0;
                                            icon_avatar(ui, icons::SERVER, 36.0, 16.0);
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 3.0;
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&h.name)
                                                            .size(14.5)
                                                            .strong()
                                                            .color(t.text_primary),
                                                    )
                                                    .truncate(),
                                                );
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 5.0;
                                                    badge_pill(
                                                        ui,
                                                        &h.group,
                                                        t.pill_bg,
                                                        t.pill_fg,
                                                        false,
                                                    );
                                                    badge_pill(
                                                        ui,
                                                        &h.terminal_type,
                                                        t.pill_bg,
                                                        t.pill_fg,
                                                        true,
                                                    );
                                                });
                                            });
                                        });

                                        ui.add_space(10.0);

                                        // Middle row: endpoint + auth
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(h.endpoint_display())
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(t.text_secondary),
                                            )
                                            .truncate(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(auth)
                                                    .size(11.5)
                                                    .color(t.text_tertiary),
                                            )
                                            .truncate(),
                                        );

                                        ui.add_space(10.0);

                                        // Bottom row: actions
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            if accent_button(ui, Some(icons::TERMINAL), "Terminal")
                                                .clicked()
                                            {
                                                action_terminal = Some((*h).clone());
                                            }
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.spacing_mut().item_spacing.x = 5.0;
                                                    if icon_button(
                                                        ui,
                                                        icons::DELETE,
                                                        "Delete Host",
                                                    )
                                                    .clicked()
                                                    {
                                                        action_delete = Some((*h).clone());
                                                    }
                                                    if icon_button(ui, icons::EDIT, "Edit Host")
                                                        .clicked()
                                                    {
                                                        action_edit = Some((*h).clone());
                                                    }
                                                    if icon_button(
                                                        ui,
                                                        icons::TRANSFER,
                                                        "Open SCP File Transfer",
                                                    )
                                                    .clicked()
                                                    {
                                                        action_scp = Some((*h).clone());
                                                    }
                                                },
                                            );
                                        });
                                    });

                                if (idx + 1) % cols == 0 {
                                    ui.end_row();
                                }
                            }
                        });
                }
            });

        // --- Apply Deferred Card Actions ---
        if let Some(h) = action_terminal {
            app.request_open_terminal(h);
        }
        if let Some(h) = action_scp {
            app.request_open_scp(h);
        }
        if let Some(h) = action_edit {
            app.modal = Some(ActiveModal::HostEditor(HostEditorState::from_existing(
                Some(&h),
                &settings.default_terminal_type,
                settings.default_transfer_protocol,
                settings.default_keep_alive_seconds,
            )));
        }
        if let Some(h) = action_delete {
            app.modal = Some(ActiveModal::Confirm {
                title: "Delete Host".to_string(),
                body: format!(
                    "Delete '{}' ({}) and any associated tunnel definitions?",
                    h.name,
                    h.endpoint_display()
                ),
                confirm_label: "Delete".to_string(),
                action: ConfirmAction::DeleteHost(h.id),
            });
        }
    });

    if open_new_host {
        app.modal = Some(ActiveModal::HostEditor(HostEditorState::from_existing(
            None,
            &settings.default_terminal_type,
            settings.default_transfer_protocol,
            settings.default_keep_alive_seconds,
        )));
    }
}
