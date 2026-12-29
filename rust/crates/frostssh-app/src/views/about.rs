//! About page view (`AboutPage.xaml` WinUI 3 counterpart).
//!
//! Displays FrostSSH branding, package version, GPL-3.0 licensing notice, a
//! summary card of core capabilities, and the resolved path to the active
//! Windows DPAPI encrypted vault file.

use egui::RichText;

use crate::app::FrostSshApp;
use crate::theme::FluentTokens;
use crate::ui_kit::{fluent_card, page_frame};

/// Renders the About page inside the main content area.
///
/// The layout constrains content to a readable Fluent maximum width (`740` px)
/// inside a vertical `egui::ScrollArea` so narrow windows scroll smoothly
/// while wide windows stay cleanly aligned.
pub fn show(app: &mut FrostSshApp, ui: &mut egui::Ui) {
    let t = FluentTokens::for_ui(ui);

    page_frame(ui, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Cap content width to match the Fluent Design reading column.
                let max_w = ui.available_width().min(740.0);
                ui.set_max_width(max_w);

                // --- Branding Header (Logo, Version & License) ---
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 14.0;
                    if let Some(ref tex) = app.logo_texture {
                        ui.image((tex.id(), egui::vec2(64.0, 64.0)));
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(
                            RichText::new(format!("FrostSSH v{}", env!("CARGO_PKG_VERSION")))
                                .size(24.0)
                                .strong()
                                .color(t.text_primary),
                        );
                        ui.label(
                            RichText::new(
                                "Modern Pure-Rust SSH Client, Encrypted Vault, SCP GUI & Tunnel Manager",
                            )
                            .color(t.text_secondary),
                        );
                        ui.label(
                            RichText::new(
                                "Licensed under the GNU General Public License v3.0 (GPL-3.0)",
                            )
                            .size(12.0)
                            .color(t.text_tertiary),
                        );
                    });
                });

                ui.add_space(18.0);

                // --- Included Capabilities Card ---
                fluent_card(ui, 18, |ui| {
                    // Subtract horizontal card padding + stroke (38 px) so the card fills `max_w`.
                    ui.set_min_width(max_w - 38.0);
                    ui.label(
                        RichText::new("Included Capabilities")
                            .size(16.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    ui.add_space(10.0);

                    let bullets = [
                        "Multi-tabbed SSH Terminal powered by pure-Rust russh + VT100/ANSI/256-color/TrueColor renderer with support for xterm-256color, xterm, vt100, vt220, ansi, screen-256color, tmux-256color, linux, dumb, and custom TERM values.",
                        "Windows DPAPI Encrypted Secrets Vault storing SSH passwords, private/public keys, and optional key passphrases scoped to your Windows user account (100% compatible with the WinUI 3 vault).",
                        "Built-in OpenSSH Key Pair Generator supporting Ed25519, RSA (2048/3072/4096), and ECDSA (P-256/P-384/P-521) with optional bcrypt + AES-256-CTR passphrase encryption, import, and disk export.",
                        "Dual-pane SCP / SFTP File Transfer GUI with real-time progress, bidirectional drag-and-drop, external Explorer drops, recursive folder transfers, and automatic SSH ls fallback browsing.",
                        "Optional SSH Tunnel Manager for Local (-L), Remote (-R), and Dynamic SOCKS5 (-D) port forwarding, standalone or auto-started per host.",
                        "Host Key Verification (TOFU) with SHA-256 fingerprint pinning and host key change warnings.",
                    ];

                    for b in bullets {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("•").color(t.accent_text));
                            ui.label(RichText::new(b).color(t.text_secondary));
                        });
                        ui.add_space(6.0);
                    }
                });

                // --- Active Vault Path Footer ---
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Vault file:").size(12.0).color(t.text_tertiary));
                    ui.label(
                        RichText::new(app.vault.vault_file_path().display().to_string())
                            .monospace()
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                });
            });
    });
}
