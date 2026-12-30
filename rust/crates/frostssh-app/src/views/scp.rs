//! Dual-pane SCP / SFTP File Transfer page view (`ScpPage.xaml` WinUI 3 counterpart).
//!
//! Renders a three-part layout:
//! 1. A top connection toolbar for selecting a saved SSH host, choosing the
//!    transfer engine (`SCP` or `SFTP`), and connecting/disconnecting.
//! 2. A fixed-width three-column dual-pane workspace (`Local Computer` pane,
//!    center `Upload` / `Download` action column, and `Remote Server` pane)
//!    supporting Ctrl multi-select, double-click navigation, right-click
//!    context menus, bidirectional in-app drag-and-drop, and external Windows
//!    Explorer file drops.
//! 3. A bottom status and progress bar card with live transfer cancellation.

use std::path::PathBuf;

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Vec2};
use frostssh_core::{
    RemoteFileEntry, TransferProtocol, format_file_size, get_parent_remote_path,
    resolve_default_local_directory,
};

use uuid::Uuid;

use crate::app::{
    FrostSshApp, LocalFileItem, copy_to_clipboard, open_local_file, reveal_in_explorer,
};
use crate::modals::{ActiveModal, ConfirmAction, TextInputAction};
use crate::theme::{FluentTokens, STATUS_GRAY, STATUS_GREEN, STATUS_ORANGE};
use crate::ui_kit::{
    accent_button_enabled, badge_pill, fluent_card, icon_button_enabled, icon_button_sized,
    icon_text, icons, labeled_field, page_frame, page_header, standard_button_enabled, status_dot,
};

/// Renders the dual-pane SCP / SFTP File Transfer page.
///
/// Both file panes use pre-calculated fixed dimensions and explicit inner widths
/// so long filenames or scrollbars never expand a pane into its sibling column.
/// File navigation, modal launches, and transfer requests are collected as
/// deferred actions and applied after the UI layout completes.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);
    let hosts = app.vault.get_hosts();
    let settings = app.vault.get_settings();

    // Sync default local directory if changed in Settings and the user has not
    // manually navigated away from the previously applied default directory.
    let current_default =
        resolve_default_local_directory(settings.default_local_scp_directory.as_deref());
    if current_default != app.scp.applied_default_local_dir {
        let still_at_prev = app.scp.local_dir == app.scp.applied_default_local_dir;
        app.scp.applied_default_local_dir = current_default.clone();
        if still_at_prev {
            app.load_local_directory(current_default);
        }
    }

    // Auto-select an already-connected SCP session or the first saved host on initial visit.
    if app.scp.selected_host_id.is_none() {
        if let Some(sess) = app.scp.sessions.values().find(|s| s.connected) {
            app.scp.selected_host_id = Some(sess.host_id);
            app.scp.protocol = sess.protocol;
        } else if !hosts.is_empty() {
            app.scp.selected_host_id = Some(hosts[0].id);
            app.scp.protocol = hosts[0].preferred_transfer_protocol;
        }
    }

    page_frame(ui, |ui| {
        page_header(
            ui,
            "SCP File Transfer",
            "Dual-pane GUI for transferring files over SCP (or SFTP) between your PC and remote SSH servers.",
            |_| {},
        );

        ui.add_space(12.0);

        // --- Connection Toolbar Card (matches ScpPage.xaml) ---
        let mut switched_host: Option<frostssh_core::HostProfile> = None;
        let mut connect_clicked = false;
        let mut disconnect_clicked = false;

        fluent_card(ui, 12, |ui| {
            ui.set_min_width(ui.available_width());
            let avail = ui.available_width();
            let engine_w = 120.0_f32;
            let right_w = 270.0_f32;
            let host_w = (avail - engine_w - right_w - 30.0).max(200.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;

                labeled_field(ui, "Target SSH Host", |ui| {
                    let selected_label = app
                        .scp
                        .selected_host_id
                        .and_then(|id| hosts.iter().find(|h| h.id == id))
                        .map(|h| format!("{} ({})", h.name, h.endpoint_display()))
                        .or_else(|| app.scp.active_session().map(|s| s.host_name.clone()))
                        .unwrap_or_else(|| "Select a saved host...".to_string());

                    egui::ComboBox::from_id_salt("scp_host_combo")
                        .selected_text(selected_label)
                        .width(host_w)
                        .show_ui(ui, |ui| {
                            for h in &hosts {
                                let label = if app.scp.is_host_connected(h.id) {
                                    format!("{} ({}) • Connected", h.name, h.endpoint_display())
                                } else if app.is_host_connected_in_terminal(h.id) {
                                    format!("{} ({}) • Terminal", h.name, h.endpoint_display())
                                } else {
                                    format!("{} ({})", h.name, h.endpoint_display())
                                };
                                let mut current = app.scp.selected_host_id;
                                if ui.selectable_value(&mut current, Some(h.id), label).clicked()
                                    && app.scp.selected_host_id != Some(h.id)
                                {
                                    switched_host = Some(h.clone());
                                }
                            }
                        });
                });

                labeled_field(ui, "Transfer Engine", |ui| {
                    let prev_proto = app.scp.protocol;
                    egui::ComboBox::from_id_salt("scp_proto_combo")
                        .selected_text(app.scp.protocol.label())
                        .width(engine_w)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut app.scp.protocol, TransferProtocol::Scp, "SCP");
                            ui.selectable_value(
                                &mut app.scp.protocol,
                                TransferProtocol::Sftp,
                                "SFTP",
                            );
                        });
                    let new_proto = app.scp.protocol;
                    if new_proto != prev_proto
                        && let Some(sess) = app.scp.active_session_mut()
                    {
                        sess.protocol = new_proto;
                    }
                });

                labeled_field(ui, " ", |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let is_connected = app.scp.is_active_connected();
                        let is_busy = app.scp.is_active_busy();
                        if is_connected {
                            if standard_button_enabled(ui, !is_busy, None, "Disconnect").clicked() {
                                disconnect_clicked = true;
                            }
                        } else if accent_button_enabled(ui, !is_busy, None, "Connect").clicked() {
                            connect_clicked = true;
                        }

                        let (dot_color, status_label) = if is_busy && !is_connected {
                            (STATUS_ORANGE, "Connecting...")
                        } else if is_connected {
                            (STATUS_GREEN, "Connected")
                        } else {
                            (STATUS_GRAY, "Disconnected")
                        };
                        status_dot(ui, dot_color, 9.0);
                        ui.label(RichText::new(status_label).size(12.5).color(t.text_primary));
                    });
                });
            });
        });

        if let Some(host) = switched_host {
            app.select_scp_host(host);
        } else if disconnect_clicked {
            app.scp_disconnect();
        } else if connect_clicked {
            if let Some(host_id) = app.scp.selected_host_id
                && let Some(host) = app.vault.get_host(host_id)
            {
                app.connect_selected_scp_host(host);
            } else {
                app.show_message(
                    "SCP Transfer",
                    "Please select a saved SSH host first (or add one on the Hosts page).",
                );
            }
        }

        ui.add_space(10.0);

        // --- OS File Drop Handling ---
        // Handle external OS files/folders dragged from Windows Explorer directly onto
        // the window and immediately enqueue an upload when connected and idle.
        let dropped_files: Vec<PathBuf> = ui.ctx().input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped_files.is_empty() && app.scp.is_active_connected() && !app.scp.is_active_busy() {
            let items: Vec<LocalFileItem> = dropped_files
                .into_iter()
                .filter_map(|p| {
                    let name = p.file_name()?.to_string_lossy().into_owned();
                    let is_dir = p.is_dir();
                    let size_display = if is_dir {
                        "Folder".to_string()
                    } else {
                        std::fs::metadata(&p)
                            .map(|m| format_file_size(m.len()))
                            .unwrap_or_default()
                    };
                    Some(LocalFileItem {
                        name,
                        full_path: p,
                        is_directory: is_dir,
                        size_display,
                    })
                })
                .collect();
            if !items.is_empty() {
                app.scp_upload_items(items);
            }
        }

        // --- Fixed-Width 3-Column Dual-Pane Geometry ---
        // Exact WinUI 3 3-column geometry: [Local Pane] [Center Upload/Download] [Remote Pane].
        // Pre-computing `pane_w`, `pane_h`, and `inner_w` and locking each pane with
        // `set_min_size`/`set_max_size` prevents egui's horizontal auto-sizing from letting
        // long file names or ScrollArea content expand one pane and overlap the center column.
        let total_w = ui.available_width();
        let center_w = 104.0_f32;
        let gap = 10.0_f32;
        let pane_w = ((total_w - center_w - gap * 2.0) * 0.5).floor().max(230.0);
        let bottom_bar_reserve = 68.0_f32;
        let pane_h = (ui.available_height() - bottom_bar_reserve).floor().max(200.0);
        let inner_w = (pane_w - 20.0).max(200.0);

        // Deferred navigation, transfer, and modal actions collected across both panes.
        let mut local_nav_to: Option<PathBuf> = None;
        let mut remote_nav_to: Option<String> = None;
        let mut upload_now: Option<Vec<LocalFileItem>> = None;
        let mut download_now: Option<(Uuid, Vec<RemoteFileEntry>)> = None;
        let mut open_modal: Option<ActiveModal> = None;
        let mut local_refresh = false;
        let mut remote_refresh = false;

        // Pointer state + outer pane bounding rects used below for drag-and-drop hit-testing.
        let pointer_released = ui.input(|i| i.pointer.any_released());
        let pointer_pos = ui.input(|i| i.pointer.interact_pos());

        let mut local_pane_rect = egui::Rect::NOTHING;
        let mut remote_pane_rect = egui::Rect::NOTHING;

        ui.horizontal_top(|ui| {
            // Zero horizontal item spacing so only our explicit `gap` spacers separate columns.
            ui.spacing_mut().item_spacing.x = 0.0;

            // --- LEFT PANE: LOCAL COMPUTER ---
            let local_outer = ui.allocate_ui_with_layout(
                Vec2::new(pane_w, pane_h),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_min_size(Vec2::new(pane_w, pane_h));
                    ui.set_max_size(Vec2::new(pane_w, pane_h));

                    Frame::NONE
                        .fill(t.card_bg)
                        .stroke(Stroke::new(1.0_f32, t.card_stroke))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.set_min_height((pane_h - 22.0).max(160.0));
                            ui.set_max_height((pane_h - 22.0).max(160.0));

                            // Title + Drive selector
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 26.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(icon_text(icons::PC, 14.5, t.accent_text));
                                    ui.label(
                                        RichText::new("Local Computer")
                                            .size(14.0)
                                            .strong()
                                            .color(t.text_primary),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let drives = list_windows_drives();
                                        if !drives.is_empty() {
                                            let current_drive = app
                                                .scp
                                                .local_dir
                                                .to_string_lossy()
                                                .chars()
                                                .take(3)
                                                .collect::<String>();
                                            egui::ComboBox::from_id_salt("local_drive_combo")
                                                .selected_text(current_drive)
                                                .width(64.0)
                                                .show_ui(ui, |ui| {
                                                    for d in drives {
                                                        if ui.selectable_label(false, &d).clicked() {
                                                            local_nav_to = Some(PathBuf::from(d));
                                                        }
                                                    }
                                                });
                                        }
                                    });
                                },
                            );

                            ui.add_space(4.0);

                            // Path bar + Fluent icon toolbar (Up, Home, New Folder, Refresh)
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 28.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    let btns_w = 4.0 * 28.0 + 16.0;
                                    let path_w = (inner_w - btns_w).max(80.0);
                                    let path_resp = ui.add_sized(
                                        [path_w, 28.0],
                                        egui::TextEdit::singleline(&mut app.scp.local_path_input)
                                            .vertical_align(Align::Center),
                                    );
                                    if path_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        local_nav_to =
                                            Some(PathBuf::from(app.scp.local_path_input.trim()));
                                    }

                                    if icon_button_sized(
                                        ui,
                                        true,
                                        icons::UP,
                                        28.0,
                                        12.5,
                                        "Parent folder",
                                    )
                                    .clicked()
                                        && let Some(parent) = app.scp.local_dir.parent()
                                    {
                                        local_nav_to = Some(parent.to_path_buf());
                                    }
                                    if icon_button_sized(
                                        ui,
                                        true,
                                        icons::HOME,
                                        28.0,
                                        12.5,
                                        "Default local folder",
                                    )
                                    .clicked()
                                    {
                                        local_nav_to = Some(resolve_default_local_directory(
                                            settings.default_local_scp_directory.as_deref(),
                                        ));
                                    }
                                    if icon_button_sized(
                                        ui,
                                        true,
                                        icons::NEW_FOLDER,
                                        28.0,
                                        12.5,
                                        "New local folder",
                                    )
                                    .clicked()
                                    {
                                        open_modal = Some(ActiveModal::TextInput {
                                            title: "New Local Folder".to_string(),
                                            label: "Folder name:".to_string(),
                                            value: String::new(),
                                            action: TextInputAction::NewLocalFolder,
                                        });
                                    }
                                    if icon_button_sized(
                                        ui,
                                        true,
                                        icons::REFRESH,
                                        28.0,
                                        12.5,
                                        "Refresh",
                                    )
                                    .clicked()
                                    {
                                        local_refresh = true;
                                    }
                                },
                            );

                            ui.add_space(4.0);
                            ui.separator();

                            // Reserve 14 px for the vertical scrollbar so headers and rows align cleanly.
                            // `name_col_w` is shared by the left-justified header and truncated row cells.
                            let row_w = (inner_w - 14.0).max(150.0);
                            let size_col_w = 70.0_f32;
                            let name_col_w = (row_w - size_col_w - 8.0).max(70.0);

                            // Column headers (left-justified Name, right-justified Size)
                            ui.allocate_ui_with_layout(
                                Vec2::new(row_w, 18.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.add_space(6.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(name_col_w, 16.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new("Name")
                                                    .size(11.5)
                                                    .color(t.text_tertiary),
                                            );
                                        },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new("Size")
                                                .size(11.5)
                                                .color(t.text_tertiary),
                                        );
                                    });
                                },
                            );

                            ui.add_space(4.0);
                            let scroll_h = ui.available_height().max(80.0);
                            egui::ScrollArea::vertical()
                                .id_salt("local_files_scroll")
                                .max_width(inner_w)
                                .max_height(scroll_h)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.set_width(row_w);
                                    let entries = app.scp.local_entries.clone();
                                    for item in &entries {
                                        let is_sel =
                                            app.scp.selected_local.contains(&item.full_path);

                                        // Allocate the entire row as a single click+drag hitbox, then paint
                                        // selection/hover background behind a child Ui constrained to `row_rect`.
                                        let (row_rect, resp) = ui.allocate_exact_size(
                                            Vec2::new(row_w, 24.0),
                                            Sense::click_and_drag(),
                                        );

                                        if is_sel {
                                            ui.painter().rect_filled(
                                                row_rect,
                                                4.0,
                                                t.accent.linear_multiply(0.28),
                                            );
                                        } else if resp.hovered() {
                                            ui.painter().rect_filled(
                                                row_rect,
                                                4.0,
                                                t.subtle_hover,
                                            );
                                        }

                                        let mut child_ui = ui.new_child(
                                            egui::UiBuilder::new()
                                                .max_rect(row_rect.shrink2(Vec2::new(6.0, 0.0)))
                                                .layout(Layout::left_to_right(Align::Center)),
                                        );
                                        child_ui.spacing_mut().item_spacing.x = 8.0;

                                        let (glyph, icon_color) = if item.is_directory {
                                            (icons::FOLDER, t.folder_icon)
                                        } else {
                                            (icons::FILE, t.text_secondary)
                                        };
                                        child_ui.label(icon_text(glyph, 14.0, icon_color));

                                        let name_text = if item.is_directory {
                                            RichText::new(&item.name)
                                                .size(13.0)
                                                .color(t.text_primary)
                                        } else {
                                            RichText::new(&item.name)
                                                .size(13.0)
                                                .color(t.text_primary)
                                        };
                                        // Left-justified name cell clamped to `name_col_w` (minus icon+gap)
                                        // so long filenames truncate cleanly instead of colliding with Size.
                                        child_ui.allocate_ui_with_layout(
                                            Vec2::new((name_col_w - 28.0).max(40.0), 20.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(name_text)
                                                        .truncate()
                                                        .selectable(false),
                                                );
                                            },
                                        );

                                        child_ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&item.size_display)
                                                            .size(11.5)
                                                            .color(t.text_secondary),
                                                    )
                                                    .selectable(false),
                                                );
                                            },
                                        );

                                        if resp.clicked() {
                                            let ctrl = ui.input(|i| i.modifiers.ctrl);
                                            if ctrl {
                                                if is_sel {
                                                    app.scp
                                                        .selected_local
                                                        .remove(&item.full_path);
                                                } else {
                                                    app.scp
                                                        .selected_local
                                                        .insert(item.full_path.clone());
                                                }
                                            } else {
                                                app.scp.selected_local.clear();
                                                app.scp
                                                    .selected_local
                                                    .insert(item.full_path.clone());
                                            }
                                        }

                                        if resp.double_clicked() && item.is_directory {
                                            local_nav_to = Some(item.full_path.clone());
                                        }

                                        // Start an in-app drag of all selected local items (auto-selecting
                                        // the dragged row if it was not already part of the selection).
                                        if resp.drag_started()
                                            && app.scp.is_active_connected()
                                            && !app.scp.is_active_busy()
                                        {
                                            if !app.scp.selected_local.contains(&item.full_path) {
                                                app.scp.selected_local.clear();
                                                app.scp
                                                    .selected_local
                                                    .insert(item.full_path.clone());
                                            }
                                            let dragged: Vec<LocalFileItem> = entries
                                                .iter()
                                                .filter(|e| {
                                                    app.scp.selected_local.contains(&e.full_path)
                                                })
                                                .cloned()
                                                .collect();
                                            app.scp.drag_local = Some(dragged);
                                        }

                                        resp.context_menu(|ui| {
                                            if !app.scp.selected_local.contains(&item.full_path) {
                                                app.scp.selected_local.clear();
                                                app.scp
                                                    .selected_local
                                                    .insert(item.full_path.clone());
                                            }
                                            let sel_items: Vec<LocalFileItem> = entries
                                                .iter()
                                                .filter(|e| {
                                                    app.scp.selected_local.contains(&e.full_path)
                                                })
                                                .cloned()
                                                .collect();

                                            if ui
                                                .button(if item.is_directory {
                                                    "Open Folder"
                                                } else {
                                                    "Open"
                                                })
                                                .clicked()
                                            {
                                                if item.is_directory {
                                                    local_nav_to = Some(item.full_path.clone());
                                                } else {
                                                    open_local_file(&item.full_path);
                                                }
                                                ui.close_menu();
                                            }

                                            if ui
                                                .add_enabled(
                                                    app.scp.is_active_connected()
                                                        && !app.scp.is_active_busy(),
                                                    egui::Button::new(format!(
                                                        "Upload to Remote ({})",
                                                        app.scp.protocol.label()
                                                    )),
                                                )
                                                .clicked()
                                            {
                                                upload_now = Some(sel_items.clone());
                                                ui.close_menu();
                                            }

                                            ui.separator();
                                            if ui.button("New Folder...").clicked() {
                                                open_modal = Some(ActiveModal::TextInput {
                                                    title: "New Local Folder".to_string(),
                                                    label: "Folder name:".to_string(),
                                                    value: String::new(),
                                                    action: TextInputAction::NewLocalFolder,
                                                });
                                                ui.close_menu();
                                            }
                                            if ui.button("Rename...").clicked() {
                                                open_modal = Some(ActiveModal::TextInput {
                                                    title: "Rename Local Item".to_string(),
                                                    label: "New name:".to_string(),
                                                    value: item.name.clone(),
                                                    action: TextInputAction::RenameLocal(
                                                        item.full_path.clone(),
                                                    ),
                                                });
                                                ui.close_menu();
                                            }
                                            if ui.button("Delete").clicked() {
                                                let paths: Vec<PathBuf> = sel_items
                                                    .iter()
                                                    .map(|i| i.full_path.clone())
                                                    .collect();
                                                open_modal = Some(ActiveModal::Confirm {
                                                    title: "Delete Local Item(s)".to_string(),
                                                    body: format!(
                                                        "Permanently delete {} local item(s)?",
                                                        paths.len()
                                                    ),
                                                    confirm_label: "Delete".to_string(),
                                                    action: ConfirmAction::DeleteLocalPaths(paths),
                                                });
                                                ui.close_menu();
                                            }
                                            ui.separator();
                                            if ui.button("Copy Local Path").clicked() {
                                                copy_to_clipboard(
                                                    &item.full_path.to_string_lossy(),
                                                );
                                                ui.close_menu();
                                            }
                                            if ui.button("Reveal in File Explorer").clicked() {
                                                reveal_in_explorer(&item.full_path);
                                                ui.close_menu();
                                            }
                                            if ui.button("Refresh").clicked() {
                                                local_refresh = true;
                                                ui.close_menu();
                                            }
                                        });
                                    }
                                });
                        });
                },
            );
            local_pane_rect = local_outer.response.rect;

            ui.add_space(gap);

            // --- CENTER TRANSFER ACTION BUTTONS (matches ScpPage.xaml) ---
            ui.allocate_ui_with_layout(
                Vec2::new(center_w, pane_h),
                Layout::top_down(Align::Center),
                |ui| {
                    ui.set_min_size(Vec2::new(center_w, pane_h));
                    ui.set_max_size(Vec2::new(center_w, pane_h));
                    // Vertically center the two stacked transfer buttons within `pane_h`.
                    ui.add_space((pane_h * 0.5 - 38.0).max(20.0));

                    let can_transfer = app.scp.is_active_connected() && !app.scp.is_active_busy();
                    if accent_button_enabled(ui, can_transfer, Some(icons::FORWARD), "Upload")
                        .on_hover_text("Upload selected local file(s) to remote directory")
                        .clicked()
                    {
                        let selected: Vec<LocalFileItem> = app
                            .scp
                            .local_entries
                            .iter()
                            .filter(|e| app.scp.selected_local.contains(&e.full_path))
                            .cloned()
                            .collect();
                        if selected.is_empty() {
                            app.show_message(
                                "Upload",
                                "Select one or more local files or folders to upload.",
                            );
                        } else {
                            upload_now = Some(selected);
                        }
                    }

                    ui.add_space(10.0);

                    if standard_button_enabled(ui, can_transfer, Some(icons::BACK), "Download")
                        .on_hover_text("Download selected remote file(s) to local directory")
                        .clicked()
                    {
                        let selected_with_host = app.scp.active_session().map(|sess| {
                            let items: Vec<RemoteFileEntry> = sess
                                .remote_entries
                                .iter()
                                .filter(|e| sess.selected_remote.contains(&e.full_path))
                                .cloned()
                                .collect();
                            (sess.host_id, items)
                        });
                        match selected_with_host {
                            Some((host_id, items)) if !items.is_empty() => {
                                download_now = Some((host_id, items));
                            }
                            _ => {
                                app.show_message(
                                    "Download",
                                    "Select one or more remote files or folders to download.",
                                );
                            }
                        }
                    }
                },
            );

            ui.add_space(gap);

            // --- RIGHT PANE: REMOTE SERVER ---
            let remote_outer = ui.allocate_ui_with_layout(
                Vec2::new(pane_w, pane_h),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_min_size(Vec2::new(pane_w, pane_h));
                    ui.set_max_size(Vec2::new(pane_w, pane_h));

                    Frame::NONE
                        .fill(t.card_bg)
                        .stroke(Stroke::new(1.0_f32, t.card_stroke))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.set_min_height((pane_h - 22.0).max(160.0));
                            ui.set_max_height((pane_h - 22.0).max(160.0));

                            // Snapshot active remote session metadata for the selected host.
                            let active_host_id = app.scp.selected_host_id;
                            let active_connected = app.scp.is_active_connected();
                            let active_busy = app.scp.is_active_busy();
                            let active_host_name = app
                                .scp
                                .active_session()
                                .map(|s| s.host_name.clone())
                                .unwrap_or_default();
                            let active_sftp = app
                                .scp
                                .active_session()
                                .is_some_and(|s| s.sftp_available);
                            let active_remote_dir = app
                                .scp
                                .active_session()
                                .map(|s| s.remote_dir.clone())
                                .unwrap_or_else(|| "/".to_string());
                            let active_sel_count = app
                                .scp
                                .active_session()
                                .map_or(0, |s| s.selected_remote.len());

                            // Title + Browse mode badge
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 26.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(icon_text(icons::SERVER, 14.5, t.accent_text));
                                    let header = if active_connected {
                                        format!("Remote — {active_host_name}")
                                    } else {
                                        "Remote Server".to_string()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(header)
                                                .size(14.0)
                                                .strong()
                                                .color(t.text_primary),
                                        )
                                        .truncate(),
                                    );
                                    if active_connected {
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let badge = if active_sftp {
                                                    "Browse: SFTP"
                                                } else {
                                                    "Browse: SSH ls"
                                                };
                                                badge_pill(
                                                    ui,
                                                    badge,
                                                    t.pill_bg,
                                                    t.accent_text,
                                                    false,
                                                );
                                            },
                                        );
                                    }
                                },
                            );

                            ui.add_space(4.0);

                            // Path bar + Fluent icon toolbar (Up, New Folder, Rename, Delete, Refresh)
                            let remote_enabled = active_connected && !active_busy;
                            ui.allocate_ui_with_layout(
                                Vec2::new(inner_w, 28.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    let btns_w = 5.0 * 28.0 + 20.0;
                                    let path_w = (inner_w - btns_w).max(80.0);
                                    let mut dummy_path = String::new();
                                    let path_buf = app
                                        .scp
                                        .active_session_mut()
                                        .map(|s| &mut s.remote_path_input)
                                        .unwrap_or(&mut dummy_path);
                                    let rpath_resp = ui.add_enabled(
                                        remote_enabled,
                                        egui::TextEdit::singleline(path_buf)
                                            .hint_text("/home/user")
                                            .desired_width(path_w)
                                            .vertical_align(Align::Center),
                                    );
                                    if rpath_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        remote_nav_to = Some(path_buf.trim().to_string());
                                    }

                                    if icon_button_sized(
                                        ui,
                                        remote_enabled,
                                        icons::UP,
                                        28.0,
                                        12.5,
                                        "Parent directory",
                                    )
                                    .clicked()
                                    {
                                        remote_nav_to =
                                            Some(get_parent_remote_path(&active_remote_dir));
                                    }
                                    if icon_button_sized(
                                        ui,
                                        remote_enabled,
                                        icons::NEW_FOLDER,
                                        28.0,
                                        12.5,
                                        "New remote folder",
                                    )
                                    .clicked()
                                        && let Some(host_id) = active_host_id
                                    {
                                        open_modal = Some(ActiveModal::TextInput {
                                            title: "New Remote Folder".to_string(),
                                            label: "Folder name:".to_string(),
                                            value: String::new(),
                                            action: TextInputAction::NewRemoteFolder(host_id),
                                        });
                                    }
                                    if icon_button_sized(
                                        ui,
                                        remote_enabled && active_sel_count == 1,
                                        icons::RENAME,
                                        28.0,
                                        12.5,
                                        "Rename selected",
                                    )
                                    .clicked()
                                        && let Some(sess) = app.scp.active_session()
                                        && let Some(entry) = sess
                                            .remote_entries
                                            .iter()
                                            .find(|e| sess.selected_remote.contains(&e.full_path))
                                            .cloned()
                                    {
                                        let host_id = sess.host_id;
                                        open_modal = Some(ActiveModal::TextInput {
                                            title: "Rename Remote Item".to_string(),
                                            label: "New name:".to_string(),
                                            value: entry.name.clone(),
                                            action: TextInputAction::RenameRemote(host_id, entry),
                                        });
                                    }
                                    if icon_button_enabled(
                                        ui,
                                        remote_enabled && active_sel_count > 0,
                                        icons::DELETE,
                                        "Delete selected",
                                    )
                                    .clicked()
                                        && let Some(sess) = app.scp.active_session()
                                    {
                                        let host_id = sess.host_id;
                                        let sel: Vec<RemoteFileEntry> = sess
                                            .remote_entries
                                            .iter()
                                            .filter(|e| sess.selected_remote.contains(&e.full_path))
                                            .cloned()
                                            .collect();
                                        if !sel.is_empty() {
                                            open_modal = Some(ActiveModal::Confirm {
                                                title: "Delete Remote Item(s)".to_string(),
                                                body: format!(
                                                    "Permanently delete {} remote item(s)?",
                                                    sel.len()
                                                ),
                                                confirm_label: "Delete".to_string(),
                                                action: ConfirmAction::DeleteRemoteEntries(
                                                    host_id, sel,
                                                ),
                                            });
                                        }
                                    }
                                    if icon_button_sized(
                                        ui,
                                        remote_enabled,
                                        icons::REFRESH,
                                        28.0,
                                        12.5,
                                        "Refresh",
                                    )
                                    .clicked()
                                    {
                                        remote_refresh = true;
                                    }
                                },
                            );

                            ui.add_space(4.0);
                            ui.separator();

                            if !active_connected {
                                ui.centered_and_justified(|ui| {
                                    let msg = if active_busy {
                                        "Connecting to remote host..."
                                    } else {
                                        "Select a saved host and click Connect.\nYou can drag files between panes or drop from Windows Explorer."
                                    };
                                    ui.label(RichText::new(msg).color(t.text_secondary));
                                });
                            } else {
                                // Match the local pane's fixed-width column budget, adding an 80 px
                                // right-justified Permissions column alongside Size.
                                let row_w = (inner_w - 14.0).max(150.0);
                                let perms_col_w = 80.0_f32;
                                let size_col_w = 64.0_f32;
                                let name_col_w =
                                    (row_w - perms_col_w - size_col_w - 14.0).max(60.0);

                                // Column headers (left-justified Name; right-justified Size & Perms)
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 18.0),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.add_space(6.0);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(name_col_w, 16.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new("Name")
                                                        .size(11.5)
                                                        .color(t.text_tertiary),
                                                );
                                            },
                                        );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.add_space(4.0);
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(perms_col_w, 16.0),
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            ui.label(
                                                                RichText::new("Perms")
                                                                    .size(11.5)
                                                                    .color(t.text_tertiary),
                                                            );
                                                        },
                                                    );
                                                    ui.add_space(10.0);
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(size_col_w, 16.0),
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            ui.label(
                                                                RichText::new("Size")
                                                                    .size(11.5)
                                                                    .color(t.text_tertiary),
                                                            );
                                                        },
                                                    );
                                                },
                                            );
                                    },
                                );

                                ui.add_space(4.0);
                                let scroll_h = ui.available_height().max(80.0);
                                egui::ScrollArea::vertical()
                                    .id_salt(("remote_files_scroll", active_host_id))
                                    .max_width(inner_w)
                                    .max_height(scroll_h)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.set_width(row_w);
                                        let entries = app
                                            .scp
                                            .active_session()
                                            .map(|s| s.remote_entries.clone())
                                            .unwrap_or_default();
                                        let host_id = active_host_id.unwrap_or_else(Uuid::nil);
                                        for entry in &entries {
                                            let is_sel = app
                                                .scp
                                                .active_session()
                                                .is_some_and(|s| {
                                                    s.selected_remote.contains(&entry.full_path)
                                                });
                                            let size_str = if entry.is_directory {
                                                "Folder".to_string()
                                            } else {
                                                format_file_size(entry.size_bytes)
                                            };

                                            let (row_rect, resp) = ui.allocate_exact_size(
                                                Vec2::new(row_w, 24.0),
                                                Sense::click_and_drag(),
                                            );

                                            if is_sel {
                                                ui.painter().rect_filled(
                                                    row_rect,
                                                    4.0,
                                                    t.accent.linear_multiply(0.28),
                                                );
                                            } else if resp.hovered() {
                                                ui.painter().rect_filled(
                                                    row_rect,
                                                    4.0,
                                                    t.subtle_hover,
                                                );
                                            }

                                            let mut child_ui = ui.new_child(
                                                egui::UiBuilder::new()
                                                    .max_rect(
                                                        row_rect.shrink2(Vec2::new(6.0, 0.0)),
                                                    )
                                                    .layout(Layout::left_to_right(Align::Center)),
                                            );
                                            child_ui.spacing_mut().item_spacing.x = 8.0;

                                            let (glyph, icon_color) = if entry.is_directory {
                                                (icons::FOLDER, t.folder_icon)
                                            } else {
                                                (icons::FILE, t.text_secondary)
                                            };
                                            child_ui.label(icon_text(glyph, 14.0, icon_color));

                                            // Left-justified truncated name cell aligned with the Name header.
                                            child_ui.allocate_ui_with_layout(
                                                Vec2::new((name_col_w - 28.0).max(40.0), 20.0),
                                                Layout::left_to_right(Align::Center),
                                                |ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&entry.name)
                                                                .size(13.0)
                                                                .color(t.text_primary),
                                                        )
                                                        .truncate()
                                                        .selectable(false),
                                                    );
                                                },
                                            );

                                            child_ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(perms_col_w, 18.0),
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(
                                                                        &entry.permissions,
                                                                    )
                                                                    .monospace()
                                                                    .size(11.0)
                                                                    .color(t.text_tertiary),
                                                                )
                                                                .selectable(false),
                                                            );
                                                        },
                                                    );
                                                    ui.add_space(10.0);
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(size_col_w, 18.0),
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(size_str)
                                                                        .size(11.5)
                                                                        .color(t.text_secondary),
                                                                )
                                                                .selectable(false),
                                                            );
                                                        },
                                                    );
                                                },
                                            );

                                            if resp.clicked() {
                                                let ctrl = ui.input(|i| i.modifiers.ctrl);
                                                if let Some(sess) = app.scp.active_session_mut() {
                                                    if ctrl {
                                                        if is_sel {
                                                            sess.selected_remote
                                                                .remove(&entry.full_path);
                                                        } else {
                                                            sess.selected_remote
                                                                .insert(entry.full_path.clone());
                                                        }
                                                    } else {
                                                        sess.selected_remote.clear();
                                                        sess.selected_remote
                                                            .insert(entry.full_path.clone());
                                                    }
                                                }
                                            }

                                            if resp.double_clicked() && entry.is_directory {
                                                remote_nav_to = Some(entry.full_path.clone());
                                            }

                                            if resp.drag_started() && !active_busy {
                                                let dragged = if let Some(sess) =
                                                    app.scp.active_session_mut()
                                                {
                                                    if !sess
                                                        .selected_remote
                                                        .contains(&entry.full_path)
                                                    {
                                                        sess.selected_remote.clear();
                                                        sess.selected_remote
                                                            .insert(entry.full_path.clone());
                                                    }
                                                    entries
                                                        .iter()
                                                        .filter(|e| {
                                                            sess.selected_remote
                                                                .contains(&e.full_path)
                                                        })
                                                        .cloned()
                                                        .collect::<Vec<_>>()
                                                } else {
                                                    Vec::new()
                                                };
                                                if !dragged.is_empty() {
                                                    app.scp.drag_remote = Some((host_id, dragged));
                                                }
                                            }

                                            resp.context_menu(|ui| {
                                                let sel_entries: Vec<RemoteFileEntry> =
                                                    if let Some(sess) =
                                                        app.scp.active_session_mut()
                                                    {
                                                        if !sess
                                                            .selected_remote
                                                            .contains(&entry.full_path)
                                                        {
                                                            sess.selected_remote.clear();
                                                            sess.selected_remote
                                                                .insert(entry.full_path.clone());
                                                        }
                                                        entries
                                                            .iter()
                                                            .filter(|e| {
                                                                sess.selected_remote
                                                                    .contains(&e.full_path)
                                                            })
                                                            .cloned()
                                                            .collect()
                                                    } else {
                                                        Vec::new()
                                                    };

                                                if entry.is_directory
                                                    && ui.button("Open Folder").clicked()
                                                {
                                                    remote_nav_to = Some(entry.full_path.clone());
                                                    ui.close_menu();
                                                }
                                                if ui
                                                    .add_enabled(
                                                        !active_busy,
                                                        egui::Button::new(format!(
                                                            "Download to Local ({})",
                                                            app.scp.protocol.label()
                                                        )),
                                                    )
                                                    .clicked()
                                                {
                                                    download_now =
                                                        Some((host_id, sel_entries.clone()));
                                                    ui.close_menu();
                                                }
                                                ui.separator();
                                                if ui.button("New Folder...").clicked() {
                                                    open_modal = Some(ActiveModal::TextInput {
                                                        title: "New Remote Folder".to_string(),
                                                        label: "Folder name:".to_string(),
                                                        value: String::new(),
                                                        action: TextInputAction::NewRemoteFolder(
                                                            host_id,
                                                        ),
                                                    });
                                                    ui.close_menu();
                                                }
                                                if ui.button("Rename...").clicked() {
                                                    open_modal = Some(ActiveModal::TextInput {
                                                        title: "Rename Remote Item".to_string(),
                                                        label: "New name:".to_string(),
                                                        value: entry.name.clone(),
                                                        action: TextInputAction::RenameRemote(
                                                            host_id,
                                                            entry.clone(),
                                                        ),
                                                    });
                                                    ui.close_menu();
                                                }
                                                if ui.button("Permissions (chmod)...").clicked() {
                                                    open_modal = Some(ActiveModal::TextInput {
                                                        title: format!(
                                                            "Change Permissions — {}",
                                                            entry.name
                                                        ),
                                                        label: "Octal mode (e.g. 644 or 0755):"
                                                            .to_string(),
                                                        value: if entry.is_directory {
                                                            "755".to_string()
                                                        } else {
                                                            "644".to_string()
                                                        },
                                                        action: TextInputAction::ChmodRemote(
                                                            host_id,
                                                            entry.clone(),
                                                        ),
                                                    });
                                                    ui.close_menu();
                                                }
                                                if ui.button("Delete").clicked() {
                                                    open_modal = Some(ActiveModal::Confirm {
                                                        title: "Delete Remote Item(s)".to_string(),
                                                        body: format!(
                                                            "Permanently delete {} remote item(s)?",
                                                            sel_entries.len()
                                                        ),
                                                        confirm_label: "Delete".to_string(),
                                                        action:
                                                            ConfirmAction::DeleteRemoteEntries(
                                                                host_id,
                                                                sel_entries,
                                                            ),
                                                    });
                                                    ui.close_menu();
                                                }
                                                ui.separator();
                                                if ui.button("Copy Remote Path").clicked() {
                                                    copy_to_clipboard(&entry.full_path);
                                                    ui.close_menu();
                                                }
                                                if ui.button("Refresh").clicked() {
                                                    remote_refresh = true;
                                                    ui.close_menu();
                                                }
                                            });
                                        }
                                    });
                            }
                        });
                },
            );
            remote_pane_rect = remote_outer.response.rect;
        });

        // --- Cross-Pane Drag-and-Drop Visual Feedback & Drop Hit-Testing ---
        // Paint a floating label on the Tooltip layer while dragging and check whether
        // the pointer was released inside the opposite pane's captured bounding rect.
        if let Some(ref dragged) = app.scp.drag_local {
            if let Some(pos) = pointer_pos {
                let text = format!(
                    "Upload {} item(s) via {}",
                    dragged.len(),
                    app.scp.protocol.label()
                );
                ui.ctx()
                    .layer_painter(egui::LayerId::new(
                        egui::Order::Tooltip,
                        egui::Id::new("scp_drag_local"),
                    ))
                    .text(
                        pos + Vec2::new(14.0, 14.0),
                        egui::Align2::LEFT_TOP,
                        text,
                        egui::FontId::proportional(13.0),
                        t.accent_text,
                    );
            }
            if pointer_released {
                let items = app.scp.drag_local.take();
                if let (Some(items), Some(pos)) = (items, pointer_pos)
                    && remote_pane_rect.contains(pos)
                {
                    upload_now = Some(items);
                }
            }
        }

        if let Some((_, ref dragged)) = app.scp.drag_remote {
            if let Some(pos) = pointer_pos {
                let text = format!(
                    "Download {} item(s) via {}",
                    dragged.len(),
                    app.scp.protocol.label()
                );
                ui.ctx()
                    .layer_painter(egui::LayerId::new(
                        egui::Order::Tooltip,
                        egui::Id::new("scp_drag_remote"),
                    ))
                    .text(
                        pos + Vec2::new(14.0, 14.0),
                        egui::Align2::LEFT_TOP,
                        text,
                        egui::FontId::proportional(13.0),
                        STATUS_GREEN,
                    );
            }
            if pointer_released {
                let payload = app.scp.drag_remote.take();
                if let (Some((src_host_id, items)), Some(pos)) = (payload, pointer_pos)
                    && local_pane_rect.contains(pos)
                {
                    download_now = Some((src_host_id, items));
                }
            }
        }

        // --- Bottom Transfer Status & Progress Bar Card ---
        ui.add_space(10.0);
        let mut cancel_transfer_clicked = false;
        fluent_card(ui, 10, |ui| {
            ui.set_min_width(ui.available_width());
            let status_text = app.scp.active_status_text().to_string();
            let detail_text = app.scp.active_detail_text().to_string();
            let progress_fraction = app.scp.active_progress_fraction();
            let cancel_state = app
                .scp
                .active_session()
                .and_then(|s| s.transfer_cancel.as_ref())
                .map(frostssh_core::TransferCancelToken::is_cancelled);

            ui.horizontal(|ui| {
                ui.label(RichText::new(status_text).size(12.0).color(t.text_primary));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(already_cancelling) = cancel_state {
                        if standard_button_enabled(
                            ui,
                            !already_cancelling,
                            None,
                            if already_cancelling {
                                "Cancelling..."
                            } else {
                                "Cancel"
                            },
                        )
                        .clicked()
                        {
                            cancel_transfer_clicked = true;
                        }
                        ui.add_space(8.0);
                    }
                    ui.label(
                        RichText::new(detail_text)
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                });
            });
            ui.add_space(4.0);
            ui.add(
                egui::ProgressBar::new(progress_fraction)
                    .fill(t.accent)
                    .desired_height(5.0),
            );
        });

        if cancel_transfer_clicked {
            app.scp_cancel_transfer();
        }

        // Apply deferred actions
        if let Some(path) = local_nav_to {
            app.load_local_directory(path);
        } else if local_refresh {
            let dir = app.scp.local_dir.clone();
            app.load_local_directory(dir);
        }

        if let Some(rpath) = remote_nav_to {
            app.scp_list_remote(rpath);
        } else if remote_refresh
            && let Some(rdir) = app.scp.active_session().map(|s| s.remote_dir.clone())
        {
            app.scp_list_remote(rdir);
        }

        if let Some(items) = upload_now {
            app.scp_upload_items(items);
        }
        if let Some((host_id, items)) = download_now {
            app.scp_download_items_from_host(host_id, items);
        }
        if let Some(m) = open_modal {
            app.modal = Some(m);
        }
    });
}

/// Enumerates existing Windows drive roots (`A:\` through `Z:\`) for the local
/// pane's drive selector combo box.
///
/// Returns an empty vector on non-Windows targets where drive letters do not exist.
fn list_windows_drives() -> Vec<String> {
    #[cfg(windows)]
    {
        (b'A'..=b'Z')
            .map(|c| format!("{}:\\", c as char))
            .filter(|d| std::path::Path::new(d).exists())
            .collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}
