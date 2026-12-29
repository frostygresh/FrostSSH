//! Entry point and native runtime bootstrap for the FrostSSH desktop application.
//!
//! This binary wires together:
//! - Structured logging via `tracing_subscriber`.
//! - A shared multi-threaded Tokio `Runtime` used by all asynchronous SSH,
//!   SCP/SFTP, and port-forwarding tasks from `frostssh-core`.
//! - The encrypted `VaultService` loaded once at startup and shared across
//!   both UI state and background SSH connection factories.
//! - The `eframe` / `egui` native window hosting `app::FrostSshApp`, with the
//!   bundled application icon decoded directly from embedded PNG bytes.
//!
//! In release builds on Windows, `#![windows_subsystem = "windows"]` suppresses
//! the attached console window while preserving console output during debug builds.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod modals;
mod terminal_widget;
mod theme;
mod ui_kit;
mod views;

use std::sync::Arc;

use frostssh_core::VaultService;
use tokio::runtime::Runtime;

/// Decodes the compile-time embedded PNG logo into RGBA pixel data suitable
/// for the native window titlebar and taskbar icon.
///
/// Returns `None` if image decoding fails, allowing startup to proceed with the
/// platform default icon.
fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../../../FrostSSH/Assets/Square150x150Logo.scale-200.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

/// Bootstraps logging, the Tokio async runtime, the encrypted vault, and the
/// `eframe` native GUI event loop.
fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .init();

    // Shared async runtime owned by the app for the entire process lifetime so
    // background SSH sessions, tunnels, and transfers can run off the UI thread.
    let rt = Arc::new(
        Runtime::new().expect("Failed to initialize Tokio runtime for FrostSSH"),
    );

    // Load persisted hosts, credentials, SSH keys, tunnels, known hosts, and settings.
    // Failure is logged rather than fatal so the user can still open the UI cleanly.
    let vault = Arc::new(VaultService::new(None, None));
    if let Err(err) = vault.load() {
        tracing::error!("Failed to load FrostSSH vault: {err:#}");
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("FrostSSH")
        .with_inner_size([1240.0, 800.0])
        .with_min_inner_size([860.0, 560.0]);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "FrostSSH",
        native_options,
        Box::new(move |cc| Ok(Box::new(app::FrostSshApp::new(cc, rt, vault)))),
    )
}
