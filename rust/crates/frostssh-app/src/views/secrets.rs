//! Secrets & SSH Keys page view (`SecretsPage.xaml` WinUI 3 counterpart).
//!
//! Displays a Windows DPAPI encryption status `InfoBar` banner followed by a
//! two-tab WinUI 3 `Pivot` control (`SSH Keys` vs. `Passwords`) for generating,
//! importing, exporting, copying, editing, and deleting vault-encrypted
//! credentials.

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke};
use frostssh_core::{StoredCredential, StoredSshKey};

use crate::app::{FrostSshApp, copy_to_clipboard, export_key_pair_to_disk};
use crate::modals::{
    ActiveModal, ConfirmAction, CredentialEditorState, ImportKeyState, KeyGeneratorState,
};
use crate::theme::FluentTokens;
use crate::ui_kit::{
    accent_button, badge_pill, empty_state, icon_button, icon_text, icons, info_bar_success,
    page_frame, page_header, pivot_tab, standard_button,
};

/// Renders the Secrets & SSH Keys management page.
///
/// Switches between the `SSH Keys` (`app.secrets_tab == 0`) and `Passwords`
/// (`app.secrets_tab == 1`) Pivot tabs. Destructive and file-export actions are
/// deferred until after the page frame finishes so vault reads and modal state
/// updates never conflict.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);
    let keys = app.vault.get_ssh_keys();
    let creds = app.vault.get_credentials();

    // Deferred card actions applied after the Pivot content renders.
    let mut delete_key: Option<StoredSshKey> = None;
    let mut export_key: Option<StoredSshKey> = None;
    let mut edit_cred: Option<StoredCredential> = None;
    let mut delete_cred: Option<StoredCredential> = None;

    page_frame(ui, |ui| {
        // --- Page Header ---
        page_header(
            ui,
            "Secrets & SSH Keys",
            "Securely store SSH passwords and private/public key pairs encrypted with Windows DPAPI (CurrentUser).",
            |_| {},
        );

        ui.add_space(12.0);

        // WinUI 3 green InfoBar banner
        info_bar_success(
            ui,
            "Vault Encrypted with Windows DPAPI",
            &format!(
                "Secrets are encrypted to your Windows user profile and stored at: {}",
                app.vault.vault_file_path().display()
            ),
        );

        ui.add_space(14.0);

        // --- WinUI 3 Pivot Tabs (0 = SSH Keys, 1 = Passwords) ---
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            if pivot_tab(ui, app.secrets_tab == 0, &format!("SSH Keys ({})", keys.len())).clicked() {
                app.secrets_tab = 0;
            }
            if pivot_tab(
                ui,
                app.secrets_tab == 1,
                &format!("Passwords ({})", creds.len()),
            )
            .clicked()
            {
                app.secrets_tab = 1;
            }
        });
        ui.separator();
        ui.add_space(10.0);

        if app.secrets_tab == 0 {
            // --- SSH Keys Pivot Tab ---
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if accent_button(ui, Some(icons::KEY), "Generate Key Pair").clicked() {
                    app.modal = Some(ActiveModal::KeyGenerator(KeyGeneratorState::default()));
                }
                if standard_button(ui, Some(icons::IMPORT), "Import Existing Key").clicked() {
                    app.modal = Some(ActiveModal::ImportKey(ImportKeyState::default()));
                }
            });

            ui.add_space(12.0);

            if keys.is_empty() {
                empty_state(
                    ui,
                    icons::KEY,
                    "No SSH keys stored yet",
                    "Generate a new Ed25519, RSA, or ECDSA key pair or import an existing OpenSSH/PEM private key.",
                    None,
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("secrets_keys_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for key in &keys {
                            Frame::NONE
                                .fill(t.card_bg)
                                .stroke(Stroke::new(1.0_f32, t.card_stroke))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(16, 12))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 14.0;
                                        ui.label(icon_text(icons::KEY, 22.0, t.accent_text));

                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 4.0;
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 8.0;
                                                ui.label(
                                                    RichText::new(&key.name)
                                                        .size(15.0)
                                                        .strong()
                                                        .color(t.text_primary),
                                                );
                                                badge_pill(
                                                    ui,
                                                    &key.algorithm_display,
                                                    t.pill_bg,
                                                    t.pill_fg,
                                                    false,
                                                );
                                                if key.has_passphrase {
                                                    badge_pill(
                                                        ui,
                                                        "Passphrase Protected",
                                                        t.success_bg,
                                                        t.success_fg,
                                                        false,
                                                    );
                                                }
                                            });
                                            ui.label(
                                                RichText::new(&key.fingerprint_sha256)
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(t.text_primary),
                                            );
                                            let created = key
                                                .created_at
                                                .with_timezone(&chrono::Local)
                                                .format("%Y-%m-%d %H:%M");
                                            let subtitle = if key.comment.trim().is_empty() {
                                                format!("Created {created}")
                                            } else {
                                                format!(
                                                    "Comment: {}  •  Created {created}",
                                                    key.comment
                                                )
                                            };
                                            ui.label(
                                                RichText::new(subtitle)
                                                    .size(12.0)
                                                    .color(t.text_secondary),
                                            );
                                        });

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                if icon_button(ui, icons::DELETE, "Delete Key")
                                                    .clicked()
                                                {
                                                    delete_key = Some(key.clone());
                                                }
                                                if standard_button(
                                                    ui,
                                                    Some(icons::EXPORT),
                                                    "Export",
                                                )
                                                .on_hover_text("Export Key Pair to Disk")
                                                .clicked()
                                                {
                                                    export_key = Some(key.clone());
                                                }
                                                if standard_button(
                                                    ui,
                                                    Some(icons::COPY),
                                                    "Copy Public Key",
                                                )
                                                .on_hover_text(
                                                    "Copy Public Key (authorized_keys format)",
                                                )
                                                .clicked()
                                                {
                                                    copy_to_clipboard(&key.public_key_open_ssh);
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(6.0);
                        }
                    });
            }
        } else {
            // --- Passwords Pivot Tab ---
            ui.horizontal(|ui| {
                if accent_button(ui, Some(icons::ADD), "Add Password").clicked() {
                    app.modal = Some(ActiveModal::CredentialEditor(
                        CredentialEditorState::from_existing(None),
                    ));
                }
            });

            ui.add_space(12.0);

            if creds.is_empty() {
                empty_state(
                    ui,
                    icons::LOCK,
                    "No stored passwords yet",
                    "Add reusable SSH passwords encrypted at rest with Windows DPAPI.",
                    None,
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("secrets_creds_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for cred in &creds {
                            Frame::NONE
                                .fill(t.card_bg)
                                .stroke(Stroke::new(1.0_f32, t.card_stroke))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(16, 12))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 14.0;
                                        ui.label(icon_text(icons::LOCK, 20.0, t.accent_text));

                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 3.0;
                                            ui.label(
                                                RichText::new(&cred.name)
                                                    .size(15.0)
                                                    .strong()
                                                    .color(t.text_primary),
                                            );
                                            let user_disp = if cred.username.trim().is_empty() {
                                                "Username: (host default)".to_string()
                                            } else {
                                                format!("Username: {}", cred.username)
                                            };
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 12.0;
                                                ui.label(
                                                    RichText::new(user_disp)
                                                        .size(12.0)
                                                        .color(t.text_secondary),
                                                );
                                                if !cred.notes.trim().is_empty() {
                                                    ui.label(
                                                        RichText::new(&cred.notes)
                                                            .size(12.0)
                                                            .color(t.text_tertiary),
                                                    );
                                                }
                                            });
                                        });

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                if icon_button(
                                                    ui,
                                                    icons::DELETE,
                                                    "Delete Credential",
                                                )
                                                .clicked()
                                                {
                                                    delete_cred = Some(cred.clone());
                                                }
                                                if icon_button(ui, icons::EDIT, "Edit Credential")
                                                    .clicked()
                                                {
                                                    edit_cred = Some(cred.clone());
                                                }
                                                // Decrypt on demand via DPAPI only when the user clicks Copy.
                                                if standard_button(
                                                    ui,
                                                    Some(icons::COPY),
                                                    "Copy Password",
                                                )
                                                .on_hover_text("Copy password to clipboard")
                                                .clicked()
                                                {
                                                    match app
                                                        .vault
                                                        .reveal_credential_password(cred.id)
                                                    {
                                                        Ok(plain) => copy_to_clipboard(&plain),
                                                        Err(err) => app.show_message(
                                                            "Decrypt Failed",
                                                            &format!("{err:#}"),
                                                        ),
                                                    }
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(6.0);
                        }
                    });
            }
        }
    });

    // --- Apply Deferred Key & Credential Actions ---
    // Export decrypts the private key PEM on demand and writes both private/public files.
    if let Some(key) = export_key {
        match app.vault.reveal_ssh_key(key.id) {
            Ok((priv_pem, _)) => {
                if let Some(msg) =
                    export_key_pair_to_disk(&key.name, &priv_pem, &key.public_key_open_ssh)
                {
                    app.show_message("Key Pair Exported", &msg);
                }
            }
            Err(err) => app.show_message("Export Failed", &format!("{err:#}")),
        }
    }

    if let Some(key) = delete_key {
        app.modal = Some(ActiveModal::Confirm {
            title: "Delete SSH Key".to_string(),
            body: format!("Permanently delete SSH key '{}' from the vault?", key.name),
            confirm_label: "Delete".to_string(),
            action: ConfirmAction::DeleteSshKey(key.id),
        });
    }

    if let Some(cred) = edit_cred {
        app.modal = Some(ActiveModal::CredentialEditor(
            CredentialEditorState::from_existing(Some(&cred)),
        ));
    }

    if let Some(cred) = delete_cred {
        app.modal = Some(ActiveModal::Confirm {
            title: "Delete Password".to_string(),
            body: format!("Delete stored password '{}'?", cred.name),
            confirm_label: "Delete".to_string(),
            action: ConfirmAction::DeleteCredential(cred.id),
        });
    }
}
