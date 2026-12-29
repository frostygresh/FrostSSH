use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::RichText;
use frostssh_core::{
    AuthMethodType, HostKeyApprovalCallback, HostProfile, RemoteFileEntry, RuntimeCredentials,
    ScpTransferService, SessionConnectionState, SshConnectionFactory, SshKeyAlgorithm,
    SshKeyGeneratorService, TerminalEvent, TerminalSessionHandle, TransferCancelToken,
    TransferProtocol, TransferProgress, TunnelManagerService, TunnelProfile, TunnelRunState,
    TunnelType, VaultService, combine_remote_path, format_file_size,
    resolve_default_local_directory, spawn_terminal_session,
};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::modals::{
    ActiveModal, ConfirmAction, CredentialPromptTarget, PendingCredentialPrompt,
    PendingHostKeyPrompt, TextInputAction, render_host_editor_fields, show_credential_prompt,
    show_host_key_prompt, term_selector_ui,
};
use crate::terminal_widget::TerminalEmulatorWidget;
use crate::theme::{FluentTokens, apply_app_theme, configure_terminal_fonts};
use crate::ui_kit::{icons, nav_item};
use crate::views;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    Hosts,
    Terminal,
    Scp,
    Tunnels,
    Secrets,
    Settings,
    About,
}

#[derive(Debug, Clone)]
pub struct LocalFileItem {
    pub name: String,
    pub full_path: PathBuf,
    pub is_directory: bool,
    pub size_display: String,
}

pub struct TerminalTab {
    pub host: HostProfile,
    pub runtime_creds: Option<RuntimeCredentials>,
    pub state: SessionConnectionState,
    pub status_line: String,
    pub attached_tunnels: usize,
    pub font_size_override: Option<u16>,
    pub handle: Option<TerminalSessionHandle>,
    pub events_rx: Option<mpsc::UnboundedReceiver<TerminalEvent>>,
    pub widget: TerminalEmulatorWidget,
}

pub enum ScpUiEvent {
    Connected {
        host_name: String,
        remote_dir: String,
        sftp_available: bool,
        entries: Vec<RemoteFileEntry>,
    },
    Disconnected,
    RemoteListed {
        remote_dir: String,
        entries: Vec<RemoteFileEntry>,
    },
    Progress(TransferProgress),
    TransferDone {
        status: String,
        refresh_local: bool,
        refresh_remote: bool,
    },
    OperationDone {
        status: String,
        refresh_remote: bool,
    },
    Error {
        title: String,
        message: String,
    },
}

pub struct ScpPaneState {
    pub service: Arc<tokio::sync::Mutex<ScpTransferService>>,
    pub selected_host_id: Option<Uuid>,
    pub protocol: TransferProtocol,
    pub connected: bool,
    pub sftp_available: bool,
    pub connected_host_name: String,
    pub busy: bool,
    pub local_dir: PathBuf,
    pub local_path_input: String,
    pub applied_default_local_dir: PathBuf,
    pub local_entries: Vec<LocalFileItem>,
    pub selected_local: HashSet<PathBuf>,
    pub remote_dir: String,
    pub remote_path_input: String,
    pub remote_entries: Vec<RemoteFileEntry>,
    pub selected_remote: HashSet<String>,
    pub status_text: String,
    pub detail_text: String,
    pub progress_fraction: f32,
    pub transfer_cancel: Option<TransferCancelToken>,
    pub drag_local: Option<Vec<LocalFileItem>>,
    pub drag_remote: Option<Vec<RemoteFileEntry>>,
    pub events_tx: mpsc::UnboundedSender<ScpUiEvent>,
    pub events_rx: mpsc::UnboundedReceiver<ScpUiEvent>,
}

pub struct FrostSshApp {
    pub rt: Arc<Runtime>,
    pub vault: Arc<VaultService>,
    pub factory: Arc<SshConnectionFactory>,
    pub keygen: SshKeyGeneratorService,
    pub tunnel_manager: Arc<TunnelManagerService>,

    pub active_page: NavPage,
    pub logo_texture: Option<egui::TextureHandle>,

    // Hosts page state
    pub quick_host: String,
    pub quick_port: u16,
    pub quick_user: String,
    pub quick_term: String,
    pub hosts_search: String,

    // Secrets page Pivot tab (0 = SSH Keys, 1 = Passwords)
    pub secrets_tab: usize,

    // Terminal workspace
    pub terminal_tabs: Vec<TerminalTab>,
    pub active_terminal_idx: usize,

    // SCP / SFTP workspace
    pub scp: ScpPaneState,

    // Modals & async prompts
    pub modal: Option<ActiveModal>,
    pub show_exit_confirm: bool,
    allow_close: bool,
    pub pending_cred_prompt: Option<PendingCredentialPrompt>,
    pub pending_host_key: Option<PendingHostKeyPrompt>,
    host_key_tx: mpsc::UnboundedSender<PendingHostKeyPrompt>,
    host_key_rx: mpsc::UnboundedReceiver<PendingHostKeyPrompt>,
    ui_notify_tx: mpsc::UnboundedSender<(String, String)>,
    ui_notify_rx: mpsc::UnboundedReceiver<(String, String)>,
    egui_ctx: Option<egui::Context>,
}

impl FrostSshApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        rt: Arc<Runtime>,
        vault: Arc<VaultService>,
    ) -> Self {
        let settings = vault.get_settings();
        apply_app_theme(&cc.egui_ctx, &settings.app_theme);
        configure_terminal_fonts(&cc.egui_ctx, &settings.font_family);

        // Load bundled app logo into an egui texture
        let logo_texture = load_logo_texture(&cc.egui_ctx);

        let factory = Arc::new(SshConnectionFactory::new(vault.clone()));
        let tunnel_manager = Arc::new(TunnelManagerService::new(vault.clone(), factory.clone()));
        let scp_service = Arc::new(tokio::sync::Mutex::new(ScpTransferService::new(
            factory.clone(),
        )));

        let default_local =
            resolve_default_local_directory(settings.default_local_scp_directory.as_deref());
        let (scp_tx, scp_rx) = mpsc::unbounded_channel();
        let (hk_tx, hk_rx) = mpsc::unbounded_channel();
        let (notify_tx, notify_rx) = mpsc::unbounded_channel();

        let mut app = Self {
            rt,
            vault,
            factory,
            keygen: SshKeyGeneratorService::new(),
            tunnel_manager,
            active_page: NavPage::Hosts,
            logo_texture,
            quick_host: String::new(),
            quick_port: 22,
            quick_user: "root".to_string(),
            quick_term: settings.default_terminal_type.clone(),
            hosts_search: String::new(),
            secrets_tab: 0,
            terminal_tabs: Vec::new(),
            active_terminal_idx: 0,
            scp: ScpPaneState {
                service: scp_service,
                selected_host_id: None,
                protocol: settings.default_transfer_protocol,
                connected: false,
                sftp_available: false,
                connected_host_name: String::new(),
                busy: false,
                local_dir: default_local.clone(),
                local_path_input: default_local.to_string_lossy().into_owned(),
                applied_default_local_dir: default_local.clone(),
                local_entries: Vec::new(),
                selected_local: HashSet::new(),
                remote_dir: "/".to_string(),
                remote_path_input: String::new(),
                remote_entries: Vec::new(),
                selected_remote: HashSet::new(),
                status_text: "Ready.".to_string(),
                detail_text: String::new(),
                progress_fraction: 0.0,
                transfer_cancel: None,
                drag_local: None,
                drag_remote: None,
                events_tx: scp_tx,
                events_rx: scp_rx,
            },
            modal: None,
            show_exit_confirm: false,
            allow_close: false,
            pending_cred_prompt: None,
            pending_host_key: None,
            host_key_tx: hk_tx,
            host_key_rx: hk_rx,
            ui_notify_tx: notify_tx,
            ui_notify_rx: notify_rx,
            egui_ctx: Some(cc.egui_ctx.clone()),
        };

        app.load_local_directory(default_local);
        app
    }

    pub fn has_blocking_modal(&self) -> bool {
        self.modal.is_some()
            || self.show_exit_confirm
            || self.pending_cred_prompt.is_some()
            || self.pending_host_key.is_some()
    }

    /// Counts currently live SSH connections across terminals, SCP/SFTP, and tunnels.
    fn active_connection_counts(&self) -> (usize, bool, usize) {
        let active_terminals = self
            .terminal_tabs
            .iter()
            .filter(|t| {
                matches!(
                    t.state,
                    SessionConnectionState::Connected | SessionConnectionState::Connecting
                )
            })
            .count();
        let scp_connected = self.scp.connected;
        let active_tunnels = self.tunnel_manager.active_count();
        (active_terminals, scp_connected, active_tunnels)
    }

    fn has_active_ssh_connections(&self) -> bool {
        let (terms, scp, tunnels) = self.active_connection_counts();
        terms > 0 || scp || tunnels > 0
    }

    fn render_exit_confirm_modal(&mut self, ctx: &egui::Context) {
        if !self.show_exit_confirm {
            return;
        }

        let (terms, scp, tunnels) = self.active_connection_counts();
        let mut cancel_exit = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut confirm_exit = false;

        egui::Window::new("Active SSH Connections")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .min_width(400.0)
            .show(ctx, |ui| {
                ui.label("You still have active SSH connections open:");
                ui.add_space(6.0);

                if terms > 0 {
                    let plural = if terms == 1 { "session" } else { "sessions" };
                    ui.label(RichText::new(format!("• {terms} active terminal {plural}")).strong());
                }
                if scp {
                    ui.label(
                        RichText::new(format!(
                            "• 1 active SCP/SFTP session ({})",
                            self.scp.connected_host_name
                        ))
                        .strong(),
                    );
                }
                if tunnels > 0 {
                    let plural = if tunnels == 1 { "tunnel" } else { "tunnels" };
                    ui.label(RichText::new(format!("• {tunnels} active SSH {plural}")).strong());
                }

                ui.add_space(8.0);
                ui.label("Exiting FrostSSH will disconnect all active sessions. Do you want to exit?");
                ui.add_space(12.0);

                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        cancel_exit = true;
                    }
                    if ui
                        .button(
                            RichText::new("Exit Anyway")
                                .color(crate::theme::STATUS_RED)
                                .strong(),
                        )
                        .clicked()
                    {
                        confirm_exit = true;
                    }
                });
            });

        if cancel_exit {
            self.show_exit_confirm = false;
        } else if confirm_exit {
            self.show_exit_confirm = false;
            self.allow_close = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    pub fn show_message(&mut self, title: &str, body: &str) {
        self.modal = Some(ActiveModal::Message {
            title: title.to_string(),
            body: body.to_string(),
        });
    }

    fn make_host_key_callback(&self) -> HostKeyApprovalCallback {
        let tx = self.host_key_tx.clone();
        let ctx = self.egui_ctx.clone();
        Arc::new(move |info| {
            let tx = tx.clone();
            let ctx = ctx.clone();
            Box::pin(async move {
                let (resp_tx, resp_rx) = oneshot::channel();
                if tx
                    .send(PendingHostKeyPrompt {
                        info,
                        responder: resp_tx,
                    })
                    .is_err()
                {
                    return false;
                }
                if let Some(c) = ctx {
                    c.request_repaint();
                }
                resp_rx.await.unwrap_or(false)
            })
        })
    }

    // --- Terminal Operations ---

    pub fn request_open_terminal(&mut self, host: HostProfile) {
        let needs_pass = self.factory.needs_runtime_password(&host);
        let needs_key_pass = self.factory.needs_runtime_key_passphrase(&host);
        if needs_pass || needs_key_pass {
            self.pending_cred_prompt = Some(PendingCredentialPrompt {
                host,
                needs_password: needs_pass,
                needs_key_passphrase: needs_key_pass,
                password_input: String::new(),
                passphrase_input: String::new(),
                target: CredentialPromptTarget::OpenTerminal,
            });
            return;
        }
        self.open_terminal_with_creds(host, None);
    }

    fn open_terminal_with_creds(
        &mut self,
        host: HostProfile,
        runtime_creds: Option<RuntimeCredentials>,
    ) {
        let settings = self.vault.get_settings();
        let widget = TerminalEmulatorWidget::new(100, 30, settings.scrollback_lines);
        let cols = u32::from(widget.cols());
        let rows = u32::from(widget.rows());

        let hk_cb = self.make_host_key_callback();
        let _guard = self.rt.enter();
        let (handle, events_rx) = spawn_terminal_session(
            host.clone(),
            cols,
            rows,
            self.vault.clone(),
            self.factory.clone(),
            runtime_creds.clone(),
            Some(hk_cb),
        );

        let tab = TerminalTab {
            host,
            runtime_creds,
            state: SessionConnectionState::Connecting,
            status_line: "Connecting...".to_string(),
            attached_tunnels: 0,
            font_size_override: None,
            handle: Some(handle),
            events_rx: Some(events_rx),
            widget,
        };

        self.terminal_tabs.push(tab);
        self.active_terminal_idx = self.terminal_tabs.len() - 1;
        self.active_page = NavPage::Terminal;
    }

    pub fn reconnect_terminal_tab(&mut self, idx: usize) {
        if idx >= self.terminal_tabs.len() {
            return;
        }
        let host = self.terminal_tabs[idx].host.clone();
        let creds = self.terminal_tabs[idx].runtime_creds.clone();
        let cols = u32::from(self.terminal_tabs[idx].widget.cols());
        let rows = u32::from(self.terminal_tabs[idx].widget.rows());

        if let Some(old) = self.terminal_tabs[idx].handle.take() {
            old.disconnect();
        }

        let hk_cb = self.make_host_key_callback();
        let _guard = self.rt.enter();
        let (handle, events_rx) = spawn_terminal_session(
            host,
            cols,
            rows,
            self.vault.clone(),
            self.factory.clone(),
            creds,
            Some(hk_cb),
        );

        let tab = &mut self.terminal_tabs[idx];
        tab.handle = Some(handle);
        tab.events_rx = Some(events_rx);
        tab.state = SessionConnectionState::Connecting;
        tab.status_line = "Reconnecting...".to_string();
    }

    pub fn close_terminal_tab(&mut self, idx: usize) {
        if idx < self.terminal_tabs.len() {
            let tab = self.terminal_tabs.remove(idx);
            if let Some(handle) = tab.handle {
                handle.disconnect();
            }
            if self.active_terminal_idx >= self.terminal_tabs.len() && !self.terminal_tabs.is_empty()
            {
                self.active_terminal_idx = self.terminal_tabs.len() - 1;
            }
        }
    }

    // --- SCP / SFTP Operations ---

    pub fn request_open_scp(&mut self, host: HostProfile) {
        self.active_page = NavPage::Scp;
        self.scp.selected_host_id = Some(host.id);
        self.scp.protocol = host.preferred_transfer_protocol;

        let needs_pass = self.factory.needs_runtime_password(&host);
        let needs_key_pass = self.factory.needs_runtime_key_passphrase(&host);
        if needs_pass || needs_key_pass {
            self.pending_cred_prompt = Some(PendingCredentialPrompt {
                host,
                needs_password: needs_pass,
                needs_key_passphrase: needs_key_pass,
                password_input: String::new(),
                passphrase_input: String::new(),
                target: CredentialPromptTarget::ConnectScp,
            });
            return;
        }
        self.connect_scp_with_creds(host, None);
    }

    fn connect_scp_with_creds(
        &mut self,
        host: HostProfile,
        runtime_creds: Option<RuntimeCredentials>,
    ) {
        if self.scp.busy {
            return;
        }
        self.scp.busy = true;
        self.scp.status_text = format!("Connecting to {}...", host.endpoint_display());
        self.scp.detail_text.clear();
        self.scp.progress_fraction = 0.0;

        let service = self.scp.service.clone();
        let tx = self.scp.events_tx.clone();
        let hk_cb = self.make_host_key_callback();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let mut svc = service.lock().await;
            let host_name = host.name.clone();
            match svc.connect(host, runtime_creds, Some(hk_cb)).await {
                Ok(dir) => {
                    let sftp_avail = svc.is_sftp_available();
                    match svc.list_remote_directory(&dir).await {
                        Ok(entries) => {
                            let _ = tx.send(ScpUiEvent::Connected {
                                host_name,
                                remote_dir: dir,
                                sftp_available: sftp_avail,
                                entries,
                            });
                        }
                        Err(err) => {
                            let _ = tx.send(ScpUiEvent::Connected {
                                host_name,
                                remote_dir: dir,
                                sftp_available: sftp_avail,
                                entries: Vec::new(),
                            });
                            let _ = tx.send(ScpUiEvent::Error {
                                title: "Remote Listing Error".to_string(),
                                message: format!("{err:#}"),
                            });
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(ScpUiEvent::Error {
                        title: "SCP Connection Failed".to_string(),
                        message: format!("{err:#}"),
                    });
                }
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn scp_disconnect(&mut self) {
        let service = self.scp.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();
        self.rt.spawn(async move {
            let mut svc = service.lock().await;
            svc.disconnect().await;
            let _ = tx.send(ScpUiEvent::Disconnected);
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn scp_list_remote(&mut self, path: String) {
        if !self.scp.connected || self.scp.busy {
            return;
        }
        self.scp.busy = true;
        self.scp.status_text = format!("Listing {path}...");
        let service = self.scp.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let mut svc = service.lock().await;
            match svc.list_remote_directory(&path).await {
                Ok(entries) => {
                    let cur = svc.current_remote_directory().to_string();
                    let _ = tx.send(ScpUiEvent::RemoteListed {
                        remote_dir: cur,
                        entries,
                    });
                }
                Err(err) => {
                    let _ = tx.send(ScpUiEvent::Error {
                        title: "Remote Directory Error".to_string(),
                        message: format!("{err:#}"),
                    });
                }
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn scp_cancel_transfer(&mut self) {
        if let Some(ref cancel) = self.scp.transfer_cancel {
            cancel.cancel();
            self.scp.status_text = "Cancelling transfer...".to_string();
        }
    }

    pub fn scp_upload_items(&mut self, items: Vec<LocalFileItem>) {
        if !self.scp.connected || self.scp.busy || items.is_empty() {
            return;
        }
        let cancel_tok = TransferCancelToken::new();
        self.scp.busy = true;
        self.scp.progress_fraction = 0.0;
        self.scp.detail_text.clear();
        self.scp.transfer_cancel = Some(cancel_tok.clone());
        let proto = self.scp.protocol;
        let remote_dir = self.scp.remote_dir.clone();
        let service = self.scp.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let svc = service.lock().await;
            let count = items.len();
            let mut cb = |p: TransferProgress| {
                let _ = tx.send(ScpUiEvent::Progress(p));
                if let Some(ref c) = ctx {
                    c.request_repaint();
                }
            };

            let mut result = Ok(());
            for item in items {
                let r = if item.is_directory {
                    svc.upload_directory(
                        &item.full_path,
                        &remote_dir,
                        proto,
                        Some(&cancel_tok),
                        &mut cb,
                    )
                    .await
                } else {
                    svc.upload_file(
                        &item.full_path,
                        &remote_dir,
                        proto,
                        Some(&cancel_tok),
                        &mut cb,
                    )
                    .await
                };
                if let Err(err) = r {
                    result = Err(err);
                    break;
                }
            }

            let still_connected = svc.is_connected();
            match result {
                Ok(()) => {
                    let _ = tx.send(ScpUiEvent::TransferDone {
                        status: format!(
                            "Uploaded {count} item(s) via {} to {remote_dir}.",
                            proto.label()
                        ),
                        refresh_local: false,
                        refresh_remote: true,
                    });
                }
                Err(_) if cancel_tok.is_cancelled() => {
                    let _ = tx.send(ScpUiEvent::TransferDone {
                        status: "Upload cancelled.".to_string(),
                        refresh_local: false,
                        refresh_remote: still_connected,
                    });
                }
                Err(err) => {
                    if !still_connected {
                        let _ = tx.send(ScpUiEvent::Disconnected);
                    }
                    let _ = tx.send(ScpUiEvent::Error {
                        title: "Upload Failed".to_string(),
                        message: format!("{err:#}"),
                    });
                }
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn scp_download_items(&mut self, items: Vec<RemoteFileEntry>) {
        if !self.scp.connected || self.scp.busy || items.is_empty() {
            return;
        }
        let cancel_tok = TransferCancelToken::new();
        self.scp.busy = true;
        self.scp.progress_fraction = 0.0;
        self.scp.detail_text.clear();
        self.scp.transfer_cancel = Some(cancel_tok.clone());
        let proto = self.scp.protocol;
        let local_dir = self.scp.local_dir.clone();
        let service = self.scp.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let svc = service.lock().await;
            let count = items.len();
            let mut cb = |p: TransferProgress| {
                let _ = tx.send(ScpUiEvent::Progress(p));
                if let Some(ref c) = ctx {
                    c.request_repaint();
                }
            };

            let mut result = Ok(());
            for item in items {
                let r = if item.is_directory {
                    svc.download_directory(
                        &item,
                        &local_dir,
                        proto,
                        Some(&cancel_tok),
                        &mut cb,
                    )
                    .await
                } else {
                    svc.download_file(
                        &item,
                        &local_dir,
                        proto,
                        Some(&cancel_tok),
                        &mut cb,
                    )
                    .await
                };
                if let Err(err) = r {
                    result = Err(err);
                    break;
                }
            }

            let still_connected = svc.is_connected();
            match result {
                Ok(()) => {
                    let _ = tx.send(ScpUiEvent::TransferDone {
                        status: format!(
                            "Downloaded {count} item(s) via {} to {}.",
                            proto.label(),
                            local_dir.display()
                        ),
                        refresh_local: true,
                        refresh_remote: false,
                    });
                }
                Err(_) if cancel_tok.is_cancelled() => {
                    let _ = tx.send(ScpUiEvent::TransferDone {
                        status: "Download cancelled.".to_string(),
                        refresh_local: true,
                        refresh_remote: false,
                    });
                }
                Err(err) => {
                    if !still_connected {
                        let _ = tx.send(ScpUiEvent::Disconnected);
                    }
                    let _ = tx.send(ScpUiEvent::Error {
                        title: "Download Failed".to_string(),
                        message: format!("{err:#}"),
                    });
                }
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn load_local_directory(&mut self, path: PathBuf) {
        if !path.is_dir() {
            return;
        }
        let mut dirs_vec = Vec::new();
        let mut files_vec = Vec::new();

        match std::fs::read_dir(&path) {
            Ok(rd) => {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let is_dir = p.is_dir();
                    if is_dir {
                        dirs_vec.push(LocalFileItem {
                            name,
                            full_path: p,
                            is_directory: true,
                            size_display: "Folder".to_string(),
                        });
                    } else {
                        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        files_vec.push(LocalFileItem {
                            name,
                            full_path: p,
                            is_directory: false,
                            size_display: format_file_size(size),
                        });
                    }
                }
            }
            Err(err) => {
                self.scp.status_text = format!("Local directory error: {err}");
                return;
            }
        }

        dirs_vec.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        files_vec.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        dirs_vec.extend(files_vec);

        self.scp.local_dir = path.clone();
        self.scp.local_path_input = path.to_string_lossy().into_owned();
        self.scp.local_entries = dirs_vec;
        self.scp.selected_local.clear();
    }

    // --- Tunnel Operations ---

    pub fn toggle_tunnel(&mut self, tunnel: TunnelProfile) {
        let status = self.tunnel_manager.get_status(tunnel.id);
        if status.state == TunnelRunState::Running {
            let mgr = self.tunnel_manager.clone();
            let id = tunnel.id;
            self.rt.spawn(async move {
                mgr.stop_tunnel(id).await;
            });
            return;
        }

        let Some(host) = self.vault.get_host(tunnel.host_profile_id) else {
            self.show_message(
                "SSH Tunnel",
                "The associated SSH host could not be found.",
            );
            return;
        };

        let needs_pass = self.factory.needs_runtime_password(&host);
        let needs_key_pass = self.factory.needs_runtime_key_passphrase(&host);
        if needs_pass || needs_key_pass {
            self.pending_cred_prompt = Some(PendingCredentialPrompt {
                host,
                needs_password: needs_pass,
                needs_key_passphrase: needs_key_pass,
                password_input: String::new(),
                passphrase_input: String::new(),
                target: CredentialPromptTarget::StartTunnel(tunnel),
            });
            return;
        }

        self.start_tunnel_with_creds(tunnel, None);
    }

    fn start_tunnel_with_creds(
        &mut self,
        tunnel: TunnelProfile,
        creds: Option<RuntimeCredentials>,
    ) {
        let mgr = self.tunnel_manager.clone();
        let hk_cb = self.make_host_key_callback();
        let notify_tx = self.ui_notify_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            if let Err(err) = mgr.start_tunnel(tunnel, creds, Some(hk_cb)).await {
                let _ = notify_tx.send(("Tunnel Failed to Start".to_string(), format!("{err:#}")));
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    // --- Frame Polling ---

    fn poll_background_events(&mut self, ctx: &egui::Context) {
        // Poll incoming TOFU host key approval prompts
        if self.pending_host_key.is_none()
            && let Ok(prompt) = self.host_key_rx.try_recv()
        {
            self.pending_host_key = Some(prompt);
        }

        // Poll async UI notifications
        if self.modal.is_none()
            && let Ok((title, body)) = self.ui_notify_rx.try_recv()
        {
            self.show_message(&title, &body);
        }

        // Poll terminal session events
        let mut any_terminal_active = false;
        for tab in &mut self.terminal_tabs {
            if tab.state == SessionConnectionState::Connected
                || tab.state == SessionConnectionState::Connecting
            {
                any_terminal_active = true;
            }
            if let Some(ref mut rx) = tab.events_rx {
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        TerminalEvent::Output(bytes) => {
                            let replies = tab.widget.process_bytes(&bytes);
                            if !replies.is_empty()
                                && let Some(ref handle) = tab.handle
                            {
                                handle.send_input(replies);
                            }
                        }
                        TerminalEvent::StateChanged(st) => {
                            tab.state = st;
                            if st == SessionConnectionState::Connected {
                                tab.status_line =
                                    format!("Connected to {}", tab.host.endpoint_display());
                                // Sync the remote PTY with the actual rendered widget dimensions
                                if let Some(ref handle) = tab.handle {
                                    handle.resize(
                                        u32::from(tab.widget.cols()),
                                        u32::from(tab.widget.rows()),
                                    );
                                }
                            } else if st == SessionConnectionState::Disconnected {
                                tab.status_line = "Disconnected.".to_string();
                            }
                        }
                        TerminalEvent::StatusMessage(msg) => {
                            tab.status_line = msg;
                        }
                        TerminalEvent::Error(err) => {
                            tab.status_line = format!("Error: {err}");
                        }
                        TerminalEvent::AttachedTunnelsChanged(n) => {
                            tab.attached_tunnels = n;
                        }
                    }
                }
            }
        }

        // Poll SCP/SFTP events
        let mut refresh_remote_after: Option<String> = None;
        let mut refresh_local_after = false;

        while let Ok(ev) = self.scp.events_rx.try_recv() {
            match ev {
                ScpUiEvent::Connected {
                    host_name,
                    remote_dir,
                    sftp_available,
                    entries,
                } => {
                    self.scp.busy = false;
                    self.scp.connected = true;
                    self.scp.sftp_available = sftp_available;
                    self.scp.connected_host_name = host_name;
                    self.scp.remote_dir = remote_dir.clone();
                    self.scp.remote_path_input = remote_dir;
                    self.scp.remote_entries = entries;
                    self.scp.selected_remote.clear();
                    self.scp.status_text = "Connected.".to_string();
                    self.scp.progress_fraction = 0.0;
                }
                ScpUiEvent::Disconnected => {
                    self.scp.busy = false;
                    self.scp.connected = false;
                    self.scp.sftp_available = false;
                    self.scp.connected_host_name.clear();
                    self.scp.remote_entries.clear();
                    self.scp.remote_path_input.clear();
                    self.scp.selected_remote.clear();
                    self.scp.status_text = "Disconnected.".to_string();
                    self.scp.detail_text.clear();
                    self.scp.progress_fraction = 0.0;
                    self.scp.transfer_cancel = None;
                }
                ScpUiEvent::RemoteListed {
                    remote_dir,
                    entries,
                } => {
                    self.scp.busy = false;
                    self.scp.remote_dir = remote_dir.clone();
                    self.scp.remote_path_input = remote_dir;
                    self.scp.remote_entries = entries;
                    self.scp.selected_remote.clear();
                    self.scp.status_text = "Ready.".to_string();
                }
                ScpUiEvent::Progress(p) => {
                    let verb = if p.is_upload { "Uploading" } else { "Downloading" };
                    self.scp.progress_fraction = (p.percentage() / 100.0) as f32;
                    self.scp.status_text =
                        format!("{verb} ({}): {}", self.scp.protocol.label(), p.file_name);
                    self.scp.detail_text = format!(
                        "{} / {} ({:.0}%)",
                        format_file_size(p.bytes_transferred),
                        format_file_size(p.total_bytes),
                        p.percentage()
                    );
                }
                ScpUiEvent::TransferDone {
                    status,
                    refresh_local,
                    refresh_remote,
                } => {
                    self.scp.busy = false;
                    self.scp.transfer_cancel = None;
                    self.scp.status_text = status;
                    if !self.scp.status_text.contains("cancelled") {
                        self.scp.progress_fraction = 1.0;
                    }
                    if refresh_local {
                        refresh_local_after = true;
                    }
                    if refresh_remote {
                        refresh_remote_after = Some(self.scp.remote_dir.clone());
                    }
                }
                ScpUiEvent::OperationDone {
                    status,
                    refresh_remote,
                } => {
                    self.scp.busy = false;
                    self.scp.status_text = status;
                    if refresh_remote {
                        refresh_remote_after = Some(self.scp.remote_dir.clone());
                    }
                }
                ScpUiEvent::Error { title, message } => {
                    self.scp.busy = false;
                    self.scp.transfer_cancel = None;
                    self.scp.status_text = format!("Error: {message}");
                    self.show_message(&title, &message);
                }
            }
        }

        if refresh_local_after {
            let dir = self.scp.local_dir.clone();
            self.load_local_directory(dir);
        }
        if let Some(rdir) = refresh_remote_after {
            self.scp_list_remote(rdir);
        }

        if any_terminal_active || self.scp.busy || self.tunnel_manager.active_count() > 0 {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
    }

    // --- Modal Renderer & Dispatch ---

    fn render_active_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.modal.take() else {
            return;
        };

        let mut keep_open = true;
        let mut follow_up_msg: Option<(String, String)> = None;

        match &mut modal {
            ActiveModal::Message { title, body } => {
                egui::Window::new(title.as_str())
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(400.0)
                    .max_width(580.0)
                    .show(ctx, |ui| {
                        ui.add(egui::Label::new(body.as_str()).wrap());
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("OK").clicked() {
                                keep_open = false;
                            }
                            if ui.button("Copy").clicked() {
                                copy_to_clipboard(body.as_str());
                            }
                        });
                    });
            }

            ActiveModal::Confirm {
                title,
                body,
                confirm_label,
                action,
            } => {
                let mut confirmed = false;
                egui::Window::new(title.as_str())
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(380.0)
                    .show(ctx, |ui| {
                        ui.label(body.as_str());
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button(confirm_label.as_str()).clicked() {
                                confirmed = true;
                                keep_open = false;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if confirmed {
                    let act = action.clone();
                    self.execute_confirm_action(act);
                }
            }

            ActiveModal::TextInput {
                title,
                label,
                value,
                action,
            } => {
                let mut submit = false;
                egui::Window::new(title.as_str())
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(360.0)
                    .show(ctx, |ui| {
                        ui.label(label.as_str());
                        let resp = ui.add(
                            egui::TextEdit::singleline(value).desired_width(f32::INFINITY),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("OK").clicked() {
                                submit = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if submit {
                    keep_open = false;
                    let text = value.trim().to_string();
                    let act = action.clone();
                    if !text.is_empty()
                        && let Err(err) = self.execute_text_action(act, text)
                    {
                        follow_up_msg = Some(("Error".to_string(), format!("{err:#}")));
                    }
                }
            }

            ActiveModal::HostEditor(state) => {
                let creds = self.vault.get_credentials();
                let keys = self.vault.get_ssh_keys();
                let title = if state.existing_id.is_some() {
                    format!("Edit Host — {}", state.name)
                } else {
                    "New SSH Host".to_string()
                };
                let mut save = false;
                egui::Window::new(title)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(470.0)
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
                            render_host_editor_fields(ui, state, &creds, &keys);
                        });
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Save").clicked() {
                                save = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if save {
                    if state.hostname.trim().is_empty() {
                        follow_up_msg = Some((
                            "Validation Error".to_string(),
                            "Hostname is required.".to_string(),
                        ));
                        keep_open = false;
                    } else {
                        let profile = HostProfile {
                            id: state.existing_id.unwrap_or_else(Uuid::new_v4),
                            name: if state.name.trim().is_empty() {
                                state.hostname.trim().to_string()
                            } else {
                                state.name.trim().to_string()
                            },
                            group: if state.group.trim().is_empty() {
                                "Default".to_string()
                            } else {
                                state.group.trim().to_string()
                            },
                            hostname: state.hostname.trim().to_string(),
                            port: state.port,
                            username: if state.username.trim().is_empty() {
                                "root".to_string()
                            } else {
                                state.username.trim().to_string()
                            },
                            auth_method: state.auth_method,
                            credential_id: if state.auth_method == AuthMethodType::Password {
                                state.credential_id
                            } else {
                                None
                            },
                            ssh_key_id: if state.auth_method == AuthMethodType::PrivateKey {
                                state.ssh_key_id
                            } else {
                                None
                            },
                            terminal_type: if state.terminal_type.trim().is_empty() {
                                "xterm-256color".to_string()
                            } else {
                                state.terminal_type.trim().to_string()
                            },
                            keep_alive_seconds: state.keep_alive_seconds,
                            preferred_transfer_protocol: state.transfer_protocol,
                            startup_command: if state.startup_command.trim().is_empty() {
                                None
                            } else {
                                Some(state.startup_command.trim().to_string())
                            },
                            notes: state.notes.clone(),
                            created_at: state.created_at,
                            last_connected_at: state.last_connected_at,
                        };
                        if let Err(err) = self.vault.save_host(profile) {
                            follow_up_msg = Some(("Save Failed".to_string(), format!("{err:#}")));
                        }
                        keep_open = false;
                    }
                }
            }

            ActiveModal::CredentialEditor(state) => {
                let title = if state.existing_id.is_some() {
                    format!("Edit Credential — {}", state.name)
                } else {
                    "Add Stored Password".to_string()
                };
                let mut save = false;
                egui::Window::new(title)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(400.0)
                    .show(ctx, |ui| {
                        egui::Grid::new("cred_editor_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Credential Name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.name)
                                        .hint_text("e.g. Homelab Admin")
                                        .desired_width(240.0),
                                );
                                ui.end_row();

                                ui.label("Default Username:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.username)
                                        .hint_text("optional")
                                        .desired_width(240.0),
                                );
                                ui.end_row();

                                ui.label(if state.existing_id.is_some() {
                                    "New Password:"
                                } else {
                                    "Password:"
                                });
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.password)
                                        .password(true)
                                        .hint_text(if state.existing_id.is_some() {
                                            "Leave blank to keep existing"
                                        } else {
                                            "Enter password"
                                        })
                                        .desired_width(240.0),
                                );
                                ui.end_row();

                                ui.label("Notes:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.notes)
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                            });

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Save").clicked() {
                                save = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if save {
                    keep_open = false;
                    if state.name.trim().is_empty() {
                        follow_up_msg = Some((
                            "Validation Error".to_string(),
                            "Credential name is required.".to_string(),
                        ));
                    } else {
                        let new_pass = if state.existing_id.is_none() {
                            Some(state.password.as_str())
                        } else if state.password.is_empty() {
                            None
                        } else {
                            Some(state.password.as_str())
                        };
                        if let Err(err) = self.vault.save_credential(
                            state.existing_id,
                            &state.name,
                            &state.username,
                            new_pass,
                            &state.notes,
                        ) {
                            follow_up_msg = Some(("Save Failed".to_string(), format!("{err:#}")));
                        }
                    }
                }
            }

            ActiveModal::KeyGenerator(state) => {
                let mut generate = false;
                egui::Window::new("Generate SSH Key Pair")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(450.0)
                    .show(ctx, |ui| {
                        egui::Grid::new("keygen_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Key Name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.name)
                                        .desired_width(270.0),
                                );
                                ui.end_row();

                                ui.label("Algorithm:");
                                egui::ComboBox::from_id_salt("keygen_algo_combo")
                                    .selected_text(state.algorithm.label())
                                    .width(270.0)
                                    .show_ui(ui, |ui| {
                                        for algo in SshKeyAlgorithm::ALL {
                                            ui.selectable_value(
                                                &mut state.algorithm,
                                                *algo,
                                                algo.label(),
                                            );
                                        }
                                    });
                                ui.end_row();

                                ui.label("Comment:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.comment)
                                        .desired_width(270.0),
                                );
                                ui.end_row();

                                ui.label("Passphrase (opt):");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.passphrase)
                                        .password(true)
                                        .hint_text("Leave blank for no passphrase")
                                        .desired_width(270.0),
                                );
                                ui.end_row();
                            });

                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut state.save_passphrase,
                            "Store passphrase encrypted inside FrostSSH DPAPI vault",
                        );
                        ui.checkbox(
                            &mut state.export_to_disk,
                            "Also export private & .pub files to disk after generating",
                        );

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Generate").clicked() {
                                generate = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if generate {
                    keep_open = false;
                    let key_name = if state.name.trim().is_empty() {
                        format!("key_{}", chrono::Local::now().format("%Y%m%d%H%M"))
                    } else {
                        state.name.trim().to_string()
                    };
                    let pass_opt = (!state.passphrase.is_empty()).then_some(state.passphrase.as_str());
                    match self.keygen.generate(state.algorithm, &state.comment, pass_opt) {
                        Ok(pair) => {
                            let stored_pass = if state.save_passphrase { pass_opt } else { None };
                            match self.vault.save_ssh_key(
                                &key_name,
                                &pair.algorithm_display,
                                &pair.public_key_open_ssh,
                                &pair.fingerprint_sha256,
                                &pair.comment,
                                &pair.private_key_open_ssh,
                                stored_pass,
                                pair.has_passphrase,
                            ) {
                                Ok(saved) => {
                                    if state.export_to_disk {
                                        let _ = export_key_pair_to_disk(
                                            &saved.name,
                                            &pair.private_key_open_ssh,
                                            &pair.public_key_open_ssh,
                                        );
                                    }
                                    copy_to_clipboard(&pair.public_key_open_ssh);
                                    follow_up_msg = Some((
                                        "SSH Key Pair Created".to_string(),
                                        format!(
                                            "Generated {} key '{}'.\n\nFingerprint:\n{}\n\nThe public key has been copied to your clipboard so you can paste it into ~/.ssh/authorized_keys.",
                                            pair.algorithm_display,
                                            saved.name,
                                            pair.fingerprint_sha256
                                        ),
                                    ));
                                }
                                Err(err) => {
                                    follow_up_msg =
                                        Some(("Vault Save Failed".to_string(), format!("{err:#}")));
                                }
                            }
                        }
                        Err(err) => {
                            follow_up_msg =
                                Some(("Key Generation Failed".to_string(), format!("{err:#}")));
                        }
                    }
                }
            }

            ActiveModal::ImportKey(state) => {
                let mut import = false;
                egui::Window::new("Import SSH Private Key")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(470.0)
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Key Name:");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.name)
                                    .hint_text("e.g. Work Laptop Key")
                                    .desired_width(240.0),
                            );
                            if ui.button("Load from File...").clicked()
                                && let Some(path) = rfd::FileDialog::new().pick_file()
                                && let Ok(text) = std::fs::read_to_string(&path)
                            {
                                state.private_key_pem = text;
                                if state.name.trim().is_empty()
                                    && let Some(stem) = path.file_stem()
                                {
                                    state.name = stem.to_string_lossy().into_owned();
                                }
                            }
                        });

                        ui.add_space(6.0);
                        ui.label("Private Key (OpenSSH, PEM, PKCS#8, or PuTTY PPK):");
                        egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut state.private_key_pem)
                                    .code_editor()
                                    .desired_rows(7)
                                    .desired_width(f32::INFINITY),
                            );
                        });

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label("Passphrase (if encrypted):");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.passphrase)
                                    .password(true)
                                    .desired_width(220.0),
                            );
                        });
                        ui.checkbox(
                            &mut state.save_passphrase,
                            "Store passphrase encrypted inside FrostSSH vault",
                        );

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Import").clicked() {
                                import = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if import {
                    keep_open = false;
                    let pem = state.private_key_pem.trim();
                    let pass_opt = (!state.passphrase.is_empty()).then_some(state.passphrase.as_str());
                    if pem.is_empty() {
                        follow_up_msg = Some((
                            "Import Key".to_string(),
                            "Please paste or load a private key.".to_string(),
                        ));
                    } else {
                        match self.keygen.inspect_and_validate_private_key(pem, pass_opt) {
                            Ok(info) => {
                                let name = if state.name.trim().is_empty() {
                                    format!("Imported {}", info.algorithm_display)
                                } else {
                                    state.name.trim().to_string()
                                };
                                let stored_pass = if state.save_passphrase { pass_opt } else { None };
                                if let Err(err) = self.vault.save_ssh_key(
                                    &name,
                                    &info.algorithm_display,
                                    &info.public_key_open_ssh,
                                    &info.fingerprint_sha256,
                                    "Imported key",
                                    pem,
                                    stored_pass,
                                    info.has_passphrase,
                                ) {
                                    follow_up_msg =
                                        Some(("Import Failed".to_string(), format!("{err:#}")));
                                }
                            }
                            Err(err) => {
                                follow_up_msg = Some((
                                    "Invalid Private Key".to_string(),
                                    format!("Could not parse private key: {err:#}"),
                                ));
                            }
                        }
                    }
                }
            }

            ActiveModal::TunnelEditor(state) => {
                let hosts = self.vault.get_hosts();
                let title = if state.existing_id.is_some() {
                    format!("Edit Tunnel — {}", state.name)
                } else {
                    "New SSH Tunnel".to_string()
                };
                let mut save = false;
                egui::Window::new(title)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(450.0)
                    .show(ctx, |ui| {
                        egui::Grid::new("tunnel_editor_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Tunnel Name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.name)
                                        .hint_text("e.g. Postgres DB Tunnel")
                                        .desired_width(270.0),
                                );
                                ui.end_row();

                                ui.label("SSH Host:");
                                let host_label = hosts
                                    .iter()
                                    .find(|h| h.id == state.host_profile_id)
                                    .map(|h| h.name.as_str())
                                    .unwrap_or("(Select host)");
                                egui::ComboBox::from_id_salt("tunnel_host_combo")
                                    .selected_text(host_label)
                                    .width(270.0)
                                    .show_ui(ui, |ui| {
                                        for h in &hosts {
                                            ui.selectable_value(
                                                &mut state.host_profile_id,
                                                h.id,
                                                &h.name,
                                            );
                                        }
                                    });
                                ui.end_row();

                                ui.label("Forwarding Type:");
                                egui::ComboBox::from_id_salt("tunnel_type_combo")
                                    .selected_text(state.tunnel_type.short_label())
                                    .width(270.0)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(
                                            &mut state.tunnel_type,
                                            TunnelType::Local,
                                            "Local (-L) — Access remote service locally",
                                        );
                                        ui.selectable_value(
                                            &mut state.tunnel_type,
                                            TunnelType::Remote,
                                            "Remote (-R) — Expose local service remotely",
                                        );
                                        ui.selectable_value(
                                            &mut state.tunnel_type,
                                            TunnelType::Dynamic,
                                            "Dynamic SOCKS5 (-D) — Local SOCKS5 proxy",
                                        );
                                    });
                                ui.end_row();

                                ui.label("Local Bind / Port:");
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.local_bind_address)
                                            .desired_width(170.0),
                                    );
                                    ui.add(
                                        egui::DragValue::new(&mut state.local_port)
                                            .range(1..=65535),
                                    );
                                });
                                ui.end_row();

                                if state.tunnel_type != TunnelType::Dynamic {
                                    ui.label("Remote Host / Port:");
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut state.remote_host)
                                                .desired_width(170.0),
                                        );
                                        ui.add(
                                            egui::DragValue::new(&mut state.remote_port)
                                                .range(1..=65535),
                                        );
                                    });
                                    ui.end_row();
                                }
                            });

                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut state.auto_start_with_host,
                            "Auto-start this tunnel whenever opening a terminal session to this host",
                        );

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Save").clicked() {
                                save = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if save {
                    keep_open = false;
                    let profile = TunnelProfile {
                        id: state.existing_id.unwrap_or_else(Uuid::new_v4),
                        name: if state.name.trim().is_empty() {
                            format!("{} Tunnel", state.tunnel_type.short_label())
                        } else {
                            state.name.trim().to_string()
                        },
                        host_profile_id: state.host_profile_id,
                        tunnel_type: state.tunnel_type,
                        local_bind_address: if state.local_bind_address.trim().is_empty() {
                            "127.0.0.1".to_string()
                        } else {
                            state.local_bind_address.trim().to_string()
                        },
                        local_port: state.local_port,
                        remote_host: if state.remote_host.trim().is_empty() {
                            "127.0.0.1".to_string()
                        } else {
                            state.remote_host.trim().to_string()
                        },
                        remote_port: state.remote_port,
                        auto_start_with_host: state.auto_start_with_host,
                        notes: String::new(),
                    };
                    if let Err(err) = self.vault.save_tunnel(profile) {
                        follow_up_msg = Some(("Save Failed".to_string(), format!("{err:#}")));
                    }
                }
            }

            ActiveModal::QuickSession(state) => {
                let hosts = self.vault.get_hosts();
                let mut connect = false;
                egui::Window::new("New SSH Terminal Session")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .min_width(420.0)
                    .show(ctx, |ui| {
                        if !hosts.is_empty() {
                            let selected_label = state
                                .selected_host_id
                                .and_then(|id| hosts.iter().find(|h| h.id == id))
                                .map(|h| h.name.as_str())
                                .unwrap_or("Choose a saved host...");
                            ui.label("Saved Host (optional):");
                            egui::ComboBox::from_id_salt("quick_sess_host")
                                .selected_text(selected_label)
                                .width(340.0)
                                .show_ui(ui, |ui| {
                                    for h in &hosts {
                                        if ui
                                            .selectable_value(
                                                &mut state.selected_host_id,
                                                Some(h.id),
                                                format!("{} ({})", h.name, h.endpoint_display()),
                                            )
                                            .clicked()
                                        {
                                            state.hostname = h.hostname.clone();
                                            state.port = h.port;
                                            state.username = h.username.clone();
                                            state.terminal_type = h.terminal_type.clone();
                                        }
                                    }
                                });
                            ui.add_space(6.0);
                        }

                        egui::Grid::new("quick_sess_grid")
                            .num_columns(2)
                            .spacing([12.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Hostname / IP:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.hostname)
                                        .desired_width(250.0),
                                );
                                ui.end_row();

                                ui.label("Port:");
                                ui.add(egui::DragValue::new(&mut state.port).range(1..=65535));
                                ui.end_row();

                                ui.label("Username:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.username)
                                        .desired_width(250.0),
                                );
                                ui.end_row();

                                ui.label("TERM:");
                                term_selector_ui(ui, "quick_sess_term", &mut state.terminal_type);
                                ui.end_row();
                            });

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Connect").clicked() {
                                connect = true;
                            }
                            if ui.button("Cancel").clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if connect {
                    keep_open = false;
                    if let Some(id) = state.selected_host_id
                        && let Some(picked) = self.vault.get_host(id)
                        && picked.hostname.eq_ignore_ascii_case(state.hostname.trim())
                    {
                        self.request_open_terminal(picked);
                    } else if !state.hostname.trim().is_empty() {
                        let ad_hoc = HostProfile {
                            id: Uuid::nil(),
                            name: state.hostname.trim().to_string(),
                            hostname: state.hostname.trim().to_string(),
                            port: state.port,
                            username: if state.username.trim().is_empty() {
                                "root".to_string()
                            } else {
                                state.username.trim().to_string()
                            },
                            auth_method: AuthMethodType::Interactive,
                            terminal_type: if state.terminal_type.trim().is_empty() {
                                "xterm-256color".to_string()
                            } else {
                                state.terminal_type.trim().to_string()
                            },
                            keep_alive_seconds: self.vault.get_settings().default_keep_alive_seconds,
                            ..Default::default()
                        };
                        self.request_open_terminal(ad_hoc);
                    }
                }
            }
        }

        if let Some((title, body)) = follow_up_msg {
            self.show_message(&title, &body);
        } else if keep_open {
            self.modal = Some(modal);
        }
    }

    fn execute_confirm_action(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::DeleteHost(id) => {
                let _ = self.vault.delete_host(id);
            }
            ConfirmAction::DeleteCredential(id) => {
                let _ = self.vault.delete_credential(id);
            }
            ConfirmAction::DeleteSshKey(id) => {
                let _ = self.vault.delete_ssh_key(id);
            }
            ConfirmAction::DeleteTunnel(id) => {
                let mgr = self.tunnel_manager.clone();
                self.rt.spawn(async move {
                    mgr.stop_tunnel(id).await;
                });
                let _ = self.vault.delete_tunnel(id);
            }
            ConfirmAction::ClearKnownHosts => {
                let _ = self.vault.clear_known_hosts();
            }
            ConfirmAction::DeleteLocalPaths(paths) => {
                for p in paths {
                    let res = if p.is_dir() {
                        std::fs::remove_dir_all(&p)
                    } else {
                        std::fs::remove_file(&p)
                    };
                    if let Err(err) = res {
                        self.show_message("Delete Failed", &format!("{err}"));
                        break;
                    }
                }
                let dir = self.scp.local_dir.clone();
                self.load_local_directory(dir);
            }
            ConfirmAction::DeleteRemoteEntries(entries) => {
                if !self.scp.connected || self.scp.busy {
                    return;
                }
                self.scp.busy = true;
                let service = self.scp.service.clone();
                let tx = self.scp.events_tx.clone();
                let ctx = self.egui_ctx.clone();
                self.rt.spawn(async move {
                    let svc = service.lock().await;
                    for entry in entries {
                        if let Err(err) = svc.delete_remote_entry(&entry).await {
                            let _ = tx.send(ScpUiEvent::Error {
                                title: "Remote Delete Failed".to_string(),
                                message: format!("{err:#}"),
                            });
                            if let Some(c) = ctx {
                                c.request_repaint();
                            }
                            return;
                        }
                    }
                    let _ = tx.send(ScpUiEvent::OperationDone {
                        status: "Deleted remote item(s).".to_string(),
                        refresh_remote: true,
                    });
                    if let Some(c) = ctx {
                        c.request_repaint();
                    }
                });
            }
        }
    }

    fn execute_text_action(&mut self, action: TextInputAction, value: String) -> anyhow::Result<()> {
        match action {
            TextInputAction::NewLocalFolder => {
                std::fs::create_dir_all(self.scp.local_dir.join(value))?;
                let dir = self.scp.local_dir.clone();
                self.load_local_directory(dir);
            }
            TextInputAction::RenameLocal(old_path) => {
                if let Some(parent) = old_path.parent() {
                    std::fs::rename(&old_path, parent.join(value))?;
                    let dir = self.scp.local_dir.clone();
                    self.load_local_directory(dir);
                }
            }
            TextInputAction::NewRemoteFolder => {
                if self.scp.connected && !self.scp.busy {
                    self.scp.busy = true;
                    let target = combine_remote_path(&self.scp.remote_dir, &value);
                    let service = self.scp.service.clone();
                    let tx = self.scp.events_tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.rt.spawn(async move {
                        let svc = service.lock().await;
                        match svc.create_remote_directory(&target).await {
                            Ok(()) => {
                                let _ = tx.send(ScpUiEvent::OperationDone {
                                    status: format!("Created remote folder {target}."),
                                    refresh_remote: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(ScpUiEvent::Error {
                                    title: "Create Folder Failed".to_string(),
                                    message: format!("{err:#}"),
                                });
                            }
                        }
                        if let Some(c) = ctx {
                            c.request_repaint();
                        }
                    });
                }
            }
            TextInputAction::RenameRemote(entry) => {
                if self.scp.connected && !self.scp.busy {
                    self.scp.busy = true;
                    let new_path = combine_remote_path(&self.scp.remote_dir, &value);
                    let service = self.scp.service.clone();
                    let tx = self.scp.events_tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.rt.spawn(async move {
                        let svc = service.lock().await;
                        match svc.rename_remote_entry(&entry.full_path, &new_path).await {
                            Ok(()) => {
                                let _ = tx.send(ScpUiEvent::OperationDone {
                                    status: format!("Renamed to {value}."),
                                    refresh_remote: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(ScpUiEvent::Error {
                                    title: "Rename Failed".to_string(),
                                    message: format!("{err:#}"),
                                });
                            }
                        }
                        if let Some(c) = ctx {
                            c.request_repaint();
                        }
                    });
                }
            }
            TextInputAction::ChmodRemote(entry) => {
                if self.scp.connected && !self.scp.busy {
                    self.scp.busy = true;
                    let service = self.scp.service.clone();
                    let tx = self.scp.events_tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.rt.spawn(async move {
                        let svc = service.lock().await;
                        match svc.change_remote_permissions(&entry.full_path, &value).await {
                            Ok(()) => {
                                let _ = tx.send(ScpUiEvent::OperationDone {
                                    status: format!("Updated permissions of {} to {value}.", entry.name),
                                    refresh_remote: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(ScpUiEvent::Error {
                                    title: "Permissions Failed".to_string(),
                                    message: format!("{err:#}"),
                                });
                            }
                        }
                        if let Some(c) = ctx {
                            c.request_repaint();
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

impl eframe::App for FrostSshApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.egui_ctx = Some(ctx.clone());
        self.poll_background_events(ctx);

        // Intercept window close when any SSH connection is active
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            if self.has_active_ssh_connections() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.show_exit_confirm = true;
            }
        }

        let term_count = self.terminal_tabs.len();
        let tunnel_count = self.tunnel_manager.active_count();

        // --- Left Windows 11 NavigationView Sidebar ---
        let t = FluentTokens::from_dark_mode(ctx.style().visuals.dark_mode);

        egui::SidePanel::left("frostssh_nav")
            .resizable(false)
            .default_width(214.0)
            .frame(
                egui::Frame::NONE
                    .fill(t.sidebar_bg)
                    .stroke(egui::Stroke::new(1.0_f32, t.divider))
                    .inner_margin(egui::Margin::symmetric(10, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    if let Some(ref tex) = self.logo_texture {
                        ui.image((tex.id(), egui::vec2(28.0, 28.0)));
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(
                            RichText::new("FrostSSH")
                                .strong()
                                .size(15.5)
                                .color(t.text_primary),
                        );
                        ui.label(
                            RichText::new("SSH • SCP • Tunnels • Vault")
                                .size(10.5)
                                .color(t.text_tertiary),
                        );
                    });
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                let nav_items: &[(NavPage, &str, &str, Option<usize>)] = &[
                    (NavPage::Hosts, icons::SERVER, "Hosts", None),
                    (
                        NavPage::Terminal,
                        icons::TERMINAL,
                        "Terminal",
                        (term_count > 0).then_some(term_count),
                    ),
                    (NavPage::Scp, icons::TRANSFER, "SCP Transfer", None),
                    (
                        NavPage::Tunnels,
                        icons::TUNNEL,
                        "SSH Tunnels",
                        (tunnel_count > 0).then_some(tunnel_count),
                    ),
                    (NavPage::Secrets, icons::KEY, "Secrets & Keys", None),
                ];

                for &(page, glyph, label, badge) in nav_items {
                    if nav_item(ui, self.active_page == page, glyph, label, badge).clicked() {
                        self.active_page = page;
                    }
                    ui.add_space(2.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(2.0);
                    if nav_item(ui, self.active_page == NavPage::Settings, icons::SETTINGS, "Settings", None)
                        .clicked()
                    {
                        self.active_page = NavPage::Settings;
                    }
                    ui.add_space(2.0);
                    if nav_item(ui, self.active_page == NavPage::About, icons::INFO, "About", None)
                        .clicked()
                    {
                        self.active_page = NavPage::About;
                    }
                    ui.add_space(4.0);
                    ui.separator();
                });
            });

        // --- Main Content Panel ---
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(t.canvas_bg))
            .show(ctx, |ui| match self.active_page {
                NavPage::Hosts => views::hosts::show(self, ui),
                NavPage::Terminal => views::terminal::show(self, ui),
                NavPage::Scp => views::scp::show(self, ui),
                NavPage::Tunnels => views::tunnels::show(self, ui),
                NavPage::Secrets => views::secrets::show(self, ui),
                NavPage::Settings => views::settings::show(self, ui, ctx),
                NavPage::About => views::about::show(self, ui),
            });

        // --- Global Modals ---
        self.render_active_modal(ctx);

        if let Some((host, creds, target)) =
            show_credential_prompt(ctx, &mut self.pending_cred_prompt)
        {
            match target {
                CredentialPromptTarget::OpenTerminal => {
                    self.open_terminal_with_creds(host, Some(creds));
                }
                CredentialPromptTarget::ConnectScp => {
                    self.connect_scp_with_creds(host, Some(creds));
                }
                CredentialPromptTarget::StartTunnel(tunnel) => {
                    self.start_tunnel_with_creds(tunnel, Some(creds));
                }
            }
        }

        show_host_key_prompt(ctx, &mut self.pending_host_key);
        self.render_exit_confirm_modal(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        for tab in self.terminal_tabs.drain(..) {
            if let Some(handle) = tab.handle {
                handle.disconnect();
            }
        }

        let scp = self.scp.service.clone();
        let tm = self.tunnel_manager.clone();
        self.rt.block_on(async move {
            let mut svc = scp.lock().await;
            svc.disconnect().await;
            tm.stop_all().await;
        });
    }
}

// --- OS Utility Helpers ---

pub fn copy_to_clipboard(text: &str) {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text.to_string());
    }
}

pub fn paste_from_clipboard() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

pub fn open_local_file(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &path.to_string_lossy()])
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}

pub fn reveal_in_explorer(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path.display()))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        if let Some(parent) = path.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

pub fn export_key_pair_to_disk(
    suggested_name: &str,
    private_pem: &str,
    public_openssh: &str,
) -> Option<String> {
    let folder = rfd::FileDialog::new().pick_folder()?;
    let mut safe_name: String = suggested_name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | ' ' => '_',
            _ => c,
        })
        .collect();
    if safe_name.trim().is_empty() {
        safe_name = "frostssh_key".to_string();
    }

    let priv_path = folder.join(&safe_name);
    let pub_path = folder.join(format!("{safe_name}.pub"));

    if let Err(err) = std::fs::write(&priv_path, private_pem) {
        return Some(format!("Failed to write private key: {err}"));
    }
    if let Err(err) = std::fs::write(&pub_path, format!("{public_openssh}\n")) {
        return Some(format!("Failed to write public key: {err}"));
    }

    Some(format!(
        "Saved private key to:\n{}\n\nSaved public key to:\n{}",
        priv_path.display(),
        pub_path.display()
    ))
}

fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let bytes = include_bytes!("../../../../FrostSSH/Assets/Square150x150Logo.scale-200.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("frostssh_logo", color_image, egui::TextureOptions::LINEAR))
}
