//! Settings page view (`SettingsPage.xaml` WinUI 3 counterpart).
//!
//! Organizes application preferences into three centered Fluent cards:
//! 1. **Terminal Emulation & Appearance** — default `TERM`, color theme,
//!    monospace font family (hot-reloaded live via `configure_terminal_fonts`),
//!    font size, cursor style, scrollback depth, cursor blinking, 24-bit Truecolor
//!    (`COLORTERM=truecolor`) toggle, remote resource monitor status bar toggle,
//!    and status bar font size.
//! 2. **Connections & App Preferences** — default SCP/SFTP transfer engine,
//!    keep-alive interval, application theme (applied live via `apply_app_theme`),
//!    default local SCP directory with native folder picker, SCP/SFTP rekey
//!    threshold & hardware AES cipher preference, and TOFU host key verification
//!    toggle.
//! 3. **Known SSH Hosts** — pinned SHA-256 server fingerprints with per-host
//!    deletion and confirmation-gated `Clear All`.
//!
//! Any edit marks a frame-local `changed` flag and persists the updated
//! settings struct back to the encrypted vault at the end of the frame.

use egui::{Align, Layout, RichText};
use frostssh_core::{AppSettings, TerminalCursorStyle, TerminalTypeCatalog, TransferProtocol};

use crate::app::FrostSshApp;
use crate::modals::{ActiveModal, ConfirmAction};
use crate::theme::{FluentTokens, apply_app_theme, configure_terminal_fonts};
use crate::ui_kit::{
    fluent_card, icon_button, icons, labeled_field, page_frame, page_header, standard_button,
    standard_button_enabled, toggle_switch,
};

/// Renders the Settings page, applying live font and theme previews immediately
/// to `ctx` and persisting modified settings to the vault on change.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    let t = FluentTokens::for_ui(ui);
    // Work on a local snapshot and write back once at the end of the frame if `changed` is set.
    let mut settings = app.vault.get_settings();
    let mut changed = false;

    page_frame(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("settings_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Constrain settings cards to a 780 px Fluent reading column.
                let card_w = ui.available_width().min(780.0);
                ui.set_max_width(card_w);

                page_header(
                    ui,
                    "Settings",
                    "Configure terminal emulation, appearance, transfer defaults, and trusted SSH host keys.",
                    |_| {},
                );

                ui.add_space(16.0);

                // --- Card 1: Terminal Emulation & Appearance ---
                fluent_card(ui, 18, |ui| {
                    let inner_w = (card_w - 38.0).max(320.0);
                    ui.set_min_width(inner_w);

                    ui.label(
                        RichText::new("Terminal Emulation & Appearance")
                            .size(16.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    ui.add_space(12.0);

                    labeled_field(ui, "Default Terminal Type (TERM)", |ui| {
                        let current_desc = TerminalTypeCatalog::COMMON_TYPES
                            .iter()
                            .find(|o| o.term_name.eq_ignore_ascii_case(&settings.default_terminal_type))
                            .map(|o| format!("{} — {}", o.term_name, o.description))
                            .unwrap_or_else(|| settings.default_terminal_type.clone());

                        egui::ComboBox::from_id_salt("set_term_combo")
                            .selected_text(current_desc)
                            .width(inner_w)
                            .show_ui(ui, |ui| {
                                for opt in TerminalTypeCatalog::COMMON_TYPES {
                                    let label =
                                        format!("{} — {}", opt.term_name, opt.description);
                                    if ui
                                        .selectable_label(
                                            settings
                                                .default_terminal_type
                                                .eq_ignore_ascii_case(opt.term_name),
                                            label,
                                        )
                                        .clicked()
                                    {
                                        settings.default_terminal_type = opt.term_name.to_string();
                                        changed = true;
                                    }
                                }
                            });
                    });

                    ui.add_space(10.0);

                    // Two equal-width columns (accounting for 14 px horizontal spacing).
                    let half_w = ((inner_w - 14.0) * 0.5).floor();
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        labeled_field(ui, "Terminal Color Theme", |ui| {
                            egui::ComboBox::from_id_salt("set_theme_combo")
                                .selected_text(&settings.terminal_theme)
                                .width(half_w)
                                .show_ui(ui, |ui| {
                                    for theme_name in TerminalTypeCatalog::TERMINAL_THEMES {
                                        if ui
                                            .selectable_label(
                                                settings.terminal_theme == *theme_name,
                                                *theme_name,
                                            )
                                            .clicked()
                                        {
                                            settings.terminal_theme = (*theme_name).to_string();
                                            changed = true;
                                        }
                                    }
                                });
                        });

                        labeled_field(ui, "Terminal Font Family", |ui| {
                            egui::ComboBox::from_id_salt("set_font_combo")
                                .selected_text(&settings.font_family)
                                .width(half_w)
                                .show_ui(ui, |ui| {
                                    for f in TerminalTypeCatalog::MONOSPACE_FONTS {
                                        if ui
                                            .selectable_label(settings.font_family == *f, *f)
                                            .clicked()
                                        {
                                            settings.font_family = (*f).to_string();
                                            // Hot-reload the egui monospace font stack immediately for live preview.
                                            configure_terminal_fonts(ctx, f);
                                            changed = true;
                                        }
                                    }
                                });
                        });
                    });

                    ui.add_space(10.0);

                    // Three equal-width columns (accounting for 2 * 14 px gaps).
                    let third_w = ((inner_w - 28.0) / 3.0).floor();
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        labeled_field(ui, "Font Size (px)", |ui| {
                            if ui
                                .add_sized(
                                    [third_w, 28.0],
                                    egui::DragValue::new(&mut settings.font_size).range(9..=28),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        });

                        labeled_field(ui, "Cursor Style", |ui| {
                            egui::ComboBox::from_id_salt("set_cursor_combo")
                                .selected_text(settings.cursor_style.label())
                                .width(third_w)
                                .show_ui(ui, |ui| {
                                    for style in TerminalCursorStyle::ALL {
                                        if ui
                                            .selectable_value(
                                                &mut settings.cursor_style,
                                                *style,
                                                style.label(),
                                            )
                                            .changed()
                                        {
                                            changed = true;
                                        }
                                    }
                                });
                        });

                        labeled_field(ui, "Scrollback Lines", |ui| {
                            if ui
                                .add_sized(
                                    [third_w, 28.0],
                                    egui::DragValue::new(&mut settings.scrollback_lines)
                                        .range(500..=50000)
                                        .speed(100),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        });
                    });

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        ui.allocate_ui(egui::vec2(half_w, 48.0), |ui| {
                            labeled_field(ui, "Blinking Cursor", |ui| {
                                if toggle_switch(ui, &mut settings.cursor_blink, "") {
                                    changed = true;
                                }
                            });
                        });
                        ui.allocate_ui(egui::vec2(half_w, 48.0), |ui| {
                            labeled_field(ui, "24-bit Truecolor", |ui| {
                                if toggle_switch(
                                    ui,
                                    &mut settings.enable_truecolor,
                                    "COLORTERM",
                                ) {
                                    changed = true;
                                }
                            });
                        });
                    });

                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        ui.allocate_ui(egui::vec2(half_w, 48.0), |ui| {
                            labeled_field(ui, "Resource Monitor Bar", |ui| {
                                if toggle_switch(
                                    ui,
                                    &mut settings.show_terminal_resource_monitor,
                                    "CPU/Mem/Net",
                                ) {
                                    changed = true;
                                }
                            });
                        });
                        ui.allocate_ui(egui::vec2(half_w, 48.0), |ui| {
                            ui.add_enabled_ui(settings.show_terminal_resource_monitor, |ui| {
                                labeled_field(ui, "Status Bar Font Size (px)", |ui| {
                                    if ui
                                        .add_sized(
                                            [half_w, 28.0],
                                            egui::DragValue::new(
                                                &mut settings.resource_monitor_font_size,
                                            )
                                            .range(
                                                AppSettings::MIN_RESOURCE_MONITOR_FONT_SIZE
                                                    ..=AppSettings::MAX_RESOURCE_MONITOR_FONT_SIZE,
                                            ),
                                        )
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                });
                            });
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "24-bit Truecolor renders exact RGB colors and sends COLORTERM=truecolor on new SSH sessions (requires AcceptEnv COLORTERM on the remote server, or `export COLORTERM=truecolor` in your shell profile).",
                        )
                        .size(11.5)
                        .color(t.text_tertiary),
                    );
                });

                ui.add_space(14.0);

                // --- Card 2: Connections & App Preferences ---
                fluent_card(ui, 18, |ui| {
                    let inner_w = (card_w - 38.0).max(320.0);
                    ui.set_min_width(inner_w);

                    ui.label(
                        RichText::new("Connections & App Preferences")
                            .size(16.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    ui.add_space(12.0);

                    let third_w = ((inner_w - 28.0) / 3.0).floor();
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        labeled_field(ui, "Default File Transfer Engine", |ui| {
                            egui::ComboBox::from_id_salt("set_proto_combo")
                                .selected_text(settings.default_transfer_protocol.label())
                                .width(third_w)
                                .show_ui(ui, |ui| {
                                    if ui
                                        .selectable_value(
                                            &mut settings.default_transfer_protocol,
                                            TransferProtocol::Scp,
                                            "SCP",
                                        )
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                    if ui
                                        .selectable_value(
                                            &mut settings.default_transfer_protocol,
                                            TransferProtocol::Sftp,
                                            "SFTP",
                                        )
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                });
                        });

                        labeled_field(ui, "Default Keep-Alive (sec)", |ui| {
                            if ui
                                .add_sized(
                                    [third_w, 28.0],
                                    egui::DragValue::new(&mut settings.default_keep_alive_seconds)
                                        .range(0..=600),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        });

                        labeled_field(ui, "Application Theme", |ui| {
                            egui::ComboBox::from_id_salt("set_app_theme_combo")
                                .selected_text(&settings.app_theme)
                                .width(third_w)
                                .show_ui(ui, |ui| {
                                    for theme_opt in ["System", "Dark", "Light"] {
                                        if ui
                                            .selectable_label(
                                                settings.app_theme == theme_opt,
                                                theme_opt,
                                            )
                                            .clicked()
                                        {
                                            settings.app_theme = theme_opt.to_string();
                                            // Switch egui visuals immediately so the theme change previews live.
                                            apply_app_theme(ctx, theme_opt);
                                            changed = true;
                                        }
                                    }
                                });
                        });
                    });

                    ui.add_space(12.0);

                    labeled_field(
                        ui,
                        "Default Local Folder for SCP (blank = user home folder)",
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                let mut path_str = settings
                                    .default_local_scp_directory
                                    .clone()
                                    .unwrap_or_default();
                                let home_hint = dirs::home_dir()
                                    .map(|p| format!("Default: {}", p.display()))
                                    .unwrap_or_else(|| "User Home".to_string());
                                // Reserve 170 px on the right for the Browse... and Reset buttons.
                                let box_w = (inner_w - 170.0).max(160.0);
                                if ui
                                    .add_sized(
                                        [box_w, 30.0],
                                        egui::TextEdit::singleline(&mut path_str)
                                            .hint_text(home_hint)
                                            .vertical_align(Align::Center),
                                    )
                                    .changed()
                                {
                                    settings.default_local_scp_directory =
                                        if path_str.trim().is_empty() {
                                            None
                                        } else {
                                            Some(path_str)
                                        };
                                    changed = true;
                                }
                                if standard_button(ui, None, "Browse...").clicked()
                                    && let Some(folder) = rfd::FileDialog::new().pick_folder()
                                {
                                    settings.default_local_scp_directory =
                                        Some(folder.to_string_lossy().into_owned());
                                    changed = true;
                                }
                                if standard_button(ui, None, "Reset")
                                    .on_hover_text("Use user home folder")
                                    .clicked()
                                {
                                    settings.default_local_scp_directory = None;
                                    changed = true;
                                }
                            });
                        },
                    );

                    ui.add_space(12.0);

                    let half_w = ((inner_w - 14.0) * 0.5).floor();
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        labeled_field(ui, "SCP / SFTP Rekey Threshold", |ui| {
                            let format_rekey = |gb: u32| match gb {
                                1 => "1 GiB (RFC Default)".to_string(),
                                4 => "4 GiB (Recommended)".to_string(),
                                n => format!("{n} GiB"),
                            };
                            let current_label = format_rekey(settings.transfer_rekey_limit_gb);
                            egui::ComboBox::from_id_salt("set_rekey_limit_combo")
                                .selected_text(current_label)
                                .width(half_w)
                                .show_ui(ui, |ui| {
                                    for &gb in AppSettings::TRANSFER_REKEY_LIMIT_OPTIONS_GB {
                                        if ui
                                            .selectable_value(
                                                &mut settings.transfer_rekey_limit_gb,
                                                gb,
                                                format_rekey(gb),
                                            )
                                            .changed()
                                        {
                                            changed = true;
                                        }
                                    }
                                });
                        });

                        labeled_field(ui, "Prefer Hardware AES for Transfers", |ui| {
                            let resp = toggle_switch(
                                ui,
                                &mut settings.prefer_aes_for_transfers,
                                "AES-GCM / AES-CTR",
                            );
                            if resp {
                                changed = true;
                            }
                        });
                    });

                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Applied on next SCP/SFTP connection. Hardware AES enables OpenSSH's 4 GiB default server rekey limit; values above 4 GiB also require raising RekeyLimit in sshd_config.",
                        )
                        .size(11.5)
                        .color(t.text_tertiary),
                    );

                    ui.add_space(12.0);

                    labeled_field(ui, "Prompt to Verify Unknown SSH Host Keys (TOFU)", |ui| {
                        if toggle_switch(ui, &mut settings.strict_host_key_checking, "") {
                            changed = true;
                        }
                    });
                });

                ui.add_space(14.0);

                // --- Card 3: Known SSH Hosts ---
                let known_hosts = app.vault.get_known_hosts();
                let mut remove_key: Option<String> = None;

                fluent_card(ui, 18, |ui| {
                    let inner_w = (card_w - 38.0).max(320.0);
                    ui.set_min_width(inner_w);

                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Known SSH Hosts")
                                    .size(16.0)
                                    .strong()
                                    .color(t.text_primary),
                            );
                            ui.label(
                                RichText::new(
                                    "Pinned server host key fingerprints verified during connections.",
                                )
                                .size(12.0)
                                .color(t.text_secondary),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if standard_button_enabled(
                                ui,
                                !known_hosts.is_empty(),
                                None,
                                "Clear All",
                            )
                            .clicked()
                            {
                                app.modal = Some(ActiveModal::Confirm {
                                    title: "Clear Known Hosts".to_string(),
                                    body: "Remove all saved SSH host key fingerprints?".to_string(),
                                    confirm_label: "Clear All".to_string(),
                                    action: ConfirmAction::ClearKnownHosts,
                                });
                            }
                        });
                    });

                    ui.add_space(10.0);

                    if known_hosts.is_empty() {
                        ui.label(
                            RichText::new("No trusted host fingerprints saved yet.")
                                .color(t.text_secondary),
                        );
                    } else {
                        for (idx, kh) in known_hosts.iter().enumerate() {
                            if idx > 0 {
                                ui.separator();
                            }
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&kh.host_key)
                                                .strong()
                                                .color(t.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(&kh.algorithm)
                                                .size(11.5)
                                                .color(t.text_tertiary),
                                        );
                                    });
                                    ui.label(
                                        RichText::new(&kh.fingerprint_sha256)
                                            .monospace()
                                            .size(11.5)
                                            .color(t.text_secondary),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if icon_button(ui, icons::DELETE, "Remove known host").clicked()
                                    {
                                        remove_key = Some(kh.host_key.clone());
                                    }
                                });
                            });
                        }
                    }
                });

                // Apply deferred single-entry removal after iterating `known_hosts`.
                if let Some(key) = remove_key {
                    let _ = app.vault.remove_known_host(&key);
                }

                ui.add_space(16.0);
            });
    });

    // Persist modified settings to the encrypted vault once per frame.
    if changed {
        let updated = settings.clone();
        let _ = app.vault.update_settings(|s| *s = updated);
    }
}
