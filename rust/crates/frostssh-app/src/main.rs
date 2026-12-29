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

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .init();

    let rt = Arc::new(
        Runtime::new().expect("Failed to initialize Tokio runtime for FrostSSH"),
    );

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
