//! Hosts page view (`HostsPage.xaml` WinUI 3 counterpart).
//!
//! Provides a top Quick Connect bar for ad-hoc SSH sessions, a live search box
//! paired with a persisted view-mode switcher (List, Compact, and responsive
//! Tiles), and saved host profile cards with Terminal, SCP, Edit, and Delete
//! actions (plus double-click-to-connect across all view modes).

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

                        let mut btn_rects = [egui::Rect::NOTHING; 4];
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
                                        let del_resp = icon_button(ui, icons::DELETE, "Delete Host");
                                        btn_rects[0] = del_resp.rect;
                                        if del_resp.clicked() {
                                            action_delete = Some((*h).clone());
                                        }
                                        let edit_resp = icon_button(ui, icons::EDIT, "Edit Host");
                                        btn_rects[1] = edit_resp.rect;
                                        if edit_resp.clicked() {
                                            action_edit = Some((*h).clone());
                                        }
                                        let scp_resp = standard_button(ui, Some(icons::TRANSFER), "SCP")
                                            .on_hover_text("Open SCP File Transfer");
                                        btn_rects[2] = scp_resp.rect;
                                        if scp_resp.clicked() {
                                            action_scp = Some((*h).clone());
                                        }
                                        let term_resp =
                                            accent_button(ui, Some(icons::TERMINAL), "Terminal")
                                                .on_hover_text("Open SSH Terminal");
                                        btn_rects[3] = term_resp.rect;
                                        if term_resp.clicked() {
                                            action_terminal = Some((*h).clone());
                                        }
                                    });
                                });
                            })
                            .response;

                        if action_terminal.is_none()
                            && action_scp.is_none()
                            && action_edit.is_none()
                            && action_delete.is_none()
                            && card_background_double_clicked(ui, card_resp.rect, &btn_rects)
                        {
                            action_terminal = Some((*h).clone());
                        }
                        ui.add_space(6.0);
                    }
                }

                // --- Compact List View ---
                HostsViewMode::Compact => {
                    for h in &filtered {
                        let mut btn_rects = [egui::Rect::NOTHING; 4];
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
                                        let del_resp = icon_button_sized(
                                            ui,
                                            true,
                                            icons::DELETE,
                                            26.0,
                                            12.0,
                                            "Delete Host",
                                        );
                                        btn_rects[0] = del_resp.rect;
                                        if del_resp.clicked() {
                                            action_delete = Some((*h).clone());
                                        }
                                        let edit_resp = icon_button_sized(
                                            ui,
                                            true,
                                            icons::EDIT,
                                            26.0,
                                            12.0,
                                            "Edit Host",
                                        );
                                        btn_rects[1] = edit_resp.rect;
                                        if edit_resp.clicked() {
                                            action_edit = Some((*h).clone());
                                        }
                                        let scp_resp = icon_button_sized(
                                            ui,
                                            true,
                                            icons::TRANSFER,
                                            26.0,
                                            12.0,
                                            "Open SCP File Transfer",
                                        );
                                        btn_rects[2] = scp_resp.rect;
                                        if scp_resp.clicked() {
                                            action_scp = Some((*h).clone());
                                        }
                                        // Accent mini Terminal button
                                        let (rect, resp) =
                                            ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
                                        btn_rects[3] = rect;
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

                        if action_terminal.is_none()
                            && action_scp.is_none()
                            && action_edit.is_none()
                            && action_delete.is_none()
                            && card_background_double_clicked(ui, card_resp.rect, &btn_rects)
                        {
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
                    let spacing = 12.0_f32;
                    let cols = (((avail_w + spacing) / (tile_w + spacing)).floor() as usize).max(1);

                    // Lay out explicit top-aligned rows instead of `egui::Grid` (whose cells
                    // default to a horizontal layout and caused tile sections to stack sideways
                    // and overlap).
                    for (row_idx, row_hosts) in filtered.chunks(cols).enumerate() {
                        if row_idx > 0 {
                            ui.add_space(spacing);
                        }
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = spacing;
                            for h in row_hosts {
                                let auth = build_auth_summary(h);
                                match render_host_tile(ui, &t, h, &auth, tile_w) {
                                    Some(TileAction::Terminal) => {
                                        action_terminal = Some((*h).clone());
                                    }
                                    Some(TileAction::Scp) => action_scp = Some((*h).clone()),
                                    Some(TileAction::Edit) => action_edit = Some((*h).clone()),
                                    Some(TileAction::Delete) => action_delete = Some((*h).clone()),
                                    None => {}
                                }
                            }
                        });
                    }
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

/// Action triggered by interacting with a host card in Tile view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TileAction {
    Terminal,
    Scp,
    Edit,
    Delete,
}

/// Bounding rects captured for verifying tile layout geometry in tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
struct TileRects {
    card: egui::Rect,
    header: egui::Rect,
    middle: egui::Rect,
    actions: egui::Rect,
    terminal_btn: egui::Rect,
    scp_btn: egui::Rect,
    edit_btn: egui::Rect,
    delete_btn: egui::Rect,
}

/// Renders a single fixed-width host tile card with vertically stacked header,
/// endpoint/auth metadata, and action bar.
fn render_host_tile(
    ui: &mut egui::Ui,
    t: &FluentTokens,
    h: &HostProfile,
    auth: &str,
    tile_w: f32,
) -> Option<TileAction> {
    let (action, ..) = render_host_tile_with_rects(ui, t, h, auth, tile_w);
    action
}

fn render_host_tile_with_rects(
    ui: &mut egui::Ui,
    t: &FluentTokens,
    h: &HostProfile,
    auth: &str,
    tile_w: f32,
) -> (
    Option<TileAction>,
    egui::Rect,
    egui::Rect,
    egui::Rect,
    egui::Rect,
    egui::Rect,
    egui::Rect,
    egui::Rect,
    egui::Rect,
) {
    let mut action = None;
    let mut header_rect = egui::Rect::NOTHING;
    let mut middle_rect = egui::Rect::NOTHING;
    let mut actions_rect = egui::Rect::NOTHING;
    let mut terminal_rect = egui::Rect::NOTHING;
    let mut scp_rect = egui::Rect::NOTHING;
    let mut edit_rect = egui::Rect::NOTHING;
    let mut delete_rect = egui::Rect::NOTHING;

    // Subtract left+right inner margin (14 px * 2) and border stroke (1 px * 2)
    // so the outer Frame occupies exactly `tile_w` pixels.
    let inner_w = tile_w - 30.0;
    let card_resp = Frame::NONE
        .fill(t.card_bg)
        .stroke(Stroke::new(1.0_f32, t.card_stroke))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            // Explicitly enter a vertical top-down layout so the header, metadata,
            // and action rows stack vertically even when the tile sits inside a
            // horizontal row container.
            ui.vertical(|ui| {
                ui.set_min_width(inner_w);
                ui.set_max_width(inner_w);
                ui.spacing_mut().item_spacing.y = 0.0;

                // Top row: avatar + name + badges
                header_rect = ui
                    .horizontal(|ui| {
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
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                                badge_pill(ui, &h.group, t.pill_bg, t.pill_fg, false);
                                badge_pill(ui, &h.terminal_type, t.pill_bg, t.pill_fg, true);
                            });
                        });
                    })
                    .response
                    .rect;

                ui.add_space(10.0);

                // Middle row: endpoint + auth
                middle_rect = ui
                    .vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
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
                                RichText::new(auth).size(11.5).color(t.text_tertiary),
                            )
                            .truncate(),
                        );
                    })
                    .response
                    .rect;

                ui.add_space(12.0);

                // Bottom row: actions
                actions_rect = ui
                    .horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let term_resp = accent_button(ui, Some(icons::TERMINAL), "Terminal")
                            .on_hover_text("Open SSH Terminal");
                        terminal_rect = term_resp.rect;
                        if term_resp.clicked() {
                            action = Some(TileAction::Terminal);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let del_resp = icon_button(ui, icons::DELETE, "Delete Host");
                            delete_rect = del_resp.rect;
                            if del_resp.clicked() {
                                action = Some(TileAction::Delete);
                            }
                            let edit_resp = icon_button(ui, icons::EDIT, "Edit Host");
                            edit_rect = edit_resp.rect;
                            if edit_resp.clicked() {
                                action = Some(TileAction::Edit);
                            }
                            let scp_resp =
                                icon_button(ui, icons::TRANSFER, "Open SCP File Transfer");
                            scp_rect = scp_resp.rect;
                            if scp_resp.clicked() {
                                action = Some(TileAction::Scp);
                            }
                        });
                    })
                    .response
                    .rect;
            });
        })
        .response;

    if action.is_none()
        && card_background_double_clicked(
            ui,
            card_resp.rect,
            &[terminal_rect, scp_rect, edit_rect, delete_rect],
        )
    {
        action = Some(TileAction::Terminal);
    }

    (
        action,
        card_resp.rect,
        header_rect,
        middle_rect,
        actions_rect,
        terminal_rect,
        scp_rect,
        edit_rect,
        delete_rect,
    )
}

/// Returns `true` when the user double-clicks inside `card_rect` without clicking any nested
/// action button.
///
/// Checking pointer state directly avoids calling `card_resp.interact(Sense::click())` after
/// `Frame::show`, which in `egui` registers a full-card hit-box *above* child buttons and steals
/// single-clicks from Terminal, SCP, Edit, and Delete.
fn card_background_double_clicked(
    ui: &egui::Ui,
    card_rect: egui::Rect,
    button_rects: &[egui::Rect],
) -> bool {
    let Some(pos) = ui.input(|i| {
        if i.pointer.button_double_clicked(egui::PointerButton::Primary) {
            i.pointer.interact_pos()
        } else {
            None
        }
    }) else {
        return false;
    };
    card_rect.contains(pos) && !button_rects.iter().any(|r| r.contains(pos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{apply_app_theme, configure_terminal_fonts};

    fn sample_host(name: &str, hostname: &str) -> HostProfile {
        HostProfile {
            id: Uuid::new_v4(),
            name: name.to_string(),
            group: "Home Lab".to_string(),
            hostname: hostname.to_string(),
            port: 22,
            username: "bfrost".to_string(),
            terminal_type: "xterm-256color".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn tile_view_sections_stack_vertically_and_buttons_do_not_overlap() {
        let ctx = egui::Context::default();
        apply_app_theme(&ctx, "Dark");
        configure_terminal_fonts(&ctx, "Cascadia Mono");

        let mut long_host = sample_host(
            "very-long-production-cluster-node-01.internal.example.com",
            "very-long-production-cluster-node-01.internal.example.com",
        );
        long_host.username = "administrator-service-account".to_string();
        long_host.group = "Production Infrastructure".to_string();

        let hosts = [
            sample_host("kestra.frost.local", "kestra.frost.local"),
            sample_host("pi-hole.frost.local", "pi-hole.frost.local"),
            long_host,
        ];

        let mut raw_input = egui::RawInput::default();
        raw_input.screen_rect = Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            Vec2::new(1000.0, 600.0),
        ));

        let mut collected: Vec<TileRects> = Vec::new();
        let _ = ctx.run(raw_input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let t = FluentTokens::for_ui(ui);
                let tile_w = 286.0_f32;
                let spacing = 12.0_f32;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = spacing;
                    for h in &hosts {
                        let (
                            _,
                            card,
                            header,
                            middle,
                            actions,
                            terminal_btn,
                            scp_btn,
                            edit_btn,
                            delete_btn,
                        ) = render_host_tile_with_rects(ui, &t, h, "Key: homelab-ed25519", tile_w);
                        collected.push(TileRects {
                            card,
                            header,
                            middle,
                            actions,
                            terminal_btn,
                            scp_btn,
                            edit_btn,
                            delete_btn,
                        });
                    }
                });
            });
        });

        assert_eq!(collected.len(), 3);

        for (i, r) in collected.iter().enumerate() {
            // Card matches target width (within 1.5 px rounding).
            assert!(
                (r.card.width() - 286.0).abs() <= 1.5,
                "tile {i} width should be ~286, got {}",
                r.card.width()
            );

            // Header, middle metadata, and bottom action bar must stack vertically with no overlap.
            assert!(
                r.header.bottom() < r.middle.top(),
                "tile {i} header ({:?}) overlaps middle ({:?})",
                r.header,
                r.middle
            );
            assert!(
                r.middle.bottom() < r.actions.top(),
                "tile {i} middle ({:?}) overlaps actions ({:?})",
                r.middle,
                r.actions
            );

            // Action buttons must sit left-to-right with zero overlap and stay inside the card.
            assert!(
                r.terminal_btn.right() < r.scp_btn.left(),
                "tile {i} Terminal ({:?}) overlaps SCP ({:?})",
                r.terminal_btn,
                r.scp_btn
            );
            assert!(
                r.scp_btn.right() < r.edit_btn.left(),
                "tile {i} SCP ({:?}) overlaps Edit ({:?})",
                r.scp_btn,
                r.edit_btn
            );
            assert!(
                r.edit_btn.right() < r.delete_btn.left(),
                "tile {i} Edit ({:?}) overlaps Delete ({:?})",
                r.edit_btn,
                r.delete_btn
            );
            assert!(
                r.terminal_btn.left() >= r.card.left() && r.delete_btn.right() <= r.card.right(),
                "tile {i} buttons extend outside card ({:?})",
                r.card
            );
        }

        // Adjacent tiles in the same row must align at the top and not overlap horizontally.
        for pair in collected.windows(2) {
            assert!(
                (pair[0].card.top() - pair[1].card.top()).abs() <= 0.5,
                "tiles in the same row should share top Y: {} vs {}",
                pair[0].card.top(),
                pair[1].card.top()
            );
            assert!(
                pair[0].card.right() + 11.0 <= pair[1].card.left(),
                "adjacent tiles should be separated by spacing: {:?} vs {:?}",
                pair[0].card,
                pair[1].card
            );
        }
    }

    #[test]
    fn single_clicking_host_tile_buttons_triggers_each_action() {
        let ctx = egui::Context::default();
        configure_terminal_fonts(&ctx, "Cascadia Mono");
        apply_app_theme(&ctx, "Dark");
        let host = sample_host("pi-hole.frost.local", "pi-hole.frost.local");

        let run_frame = |events: Vec<egui::Event>, time: f64| -> (Option<TileAction>, TileRects) {
            let mut raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(600.0, 400.0),
                )),
                events,
                ..Default::default()
            };
            raw.time = Some(time);

            let mut action = None;
            let mut rects = TileRects {
                card: egui::Rect::NOTHING,
                header: egui::Rect::NOTHING,
                middle: egui::Rect::NOTHING,
                actions: egui::Rect::NOTHING,
                terminal_btn: egui::Rect::NOTHING,
                scp_btn: egui::Rect::NOTHING,
                edit_btn: egui::Rect::NOTHING,
                delete_btn: egui::Rect::NOTHING,
            };

            let _ = ctx.run(raw, |ctx| {
                let t = FluentTokens::from_dark_mode(true);
                egui::CentralPanel::default().show(ctx, |ui| {
                    let (act, card, header, middle, actions, terminal_btn, scp_btn, edit_btn, delete_btn) =
                        render_host_tile_with_rects(ui, &t, &host, "Key: default", 286.0);
                    action = act;
                    rects = TileRects {
                        card,
                        header,
                        middle,
                        actions,
                        terminal_btn,
                        scp_btn,
                        edit_btn,
                        delete_btn,
                    };
                });
            });

            (action, rects)
        };

        // Initial layout pass to discover exact button rects.
        let (_, rects) = run_frame(Vec::new(), 0.0);

        let targets = [
            (rects.terminal_btn.center(), TileAction::Terminal),
            (rects.scp_btn.center(), TileAction::Scp),
            (rects.edit_btn.center(), TileAction::Edit),
            (rects.delete_btn.center(), TileAction::Delete),
        ];

        for (idx, (pos, expected)) in targets.into_iter().enumerate() {
            let base_t = 1.0 + idx as f64;
            // Hover, press, then release on the exact button center (a single click).
            let _ = run_frame(vec![egui::Event::PointerMoved(pos)], base_t);
            let _ = run_frame(
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                base_t + 0.05,
            );
            let (action, _) = run_frame(
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                base_t + 0.10,
            );
            assert_eq!(
                action,
                Some(expected),
                "single-click on {expected:?} button at {pos:?} must fire"
            );
        }
    }
}
