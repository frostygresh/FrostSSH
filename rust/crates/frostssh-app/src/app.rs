//! Top-level `eframe` application state machine, Tokio-to-UI event bridge, and action handlers.
//!
//! [`FrostSshApp`] coordinates all views, modals, and background SSH subsystems:
//! - **Threading & polling model**: `egui` renders strictly on the main UI thread while
//!   SSH terminals, SCP/SFTP transfers, and port-forwarding tunnels execute asynchronously
//!   on the shared Tokio [`Runtime`]. Background tasks push updates over unbounded MPSC
//!   channels and call `egui::Context::request_repaint`; `FrostSshApp::poll_background_events`
//!   drains those channels non-blockingly at the start of every frame via `try_recv()`.
//! - **Exit-confirmation interception**: When the user closes the OS window while any
//!   terminal, SCP/SFTP session, or tunnel is active, `update()` issues
//!   `egui::ViewportCommand::CancelClose` and displays an exit confirmation dialog before
//!   setting `allow_close = true` and re-issuing `ViewportCommand::Close`.
//! - **Modal borrow-checker pattern**: `FrostSshApp::render_active_modal` temporarily
//!   moves `self.modal` out with `Option::take()` so `egui::Window::show` closures can
//!   mutably edit form fields while still allowing follow-up calls on `&mut self` (such as
//!   saving to `VaultService` or launching a session) after the closure finishes.
//! - **`frostssh-core` integration**: Owns shared `Arc` handles to [`VaultService`],
//!   [`SshConnectionFactory`], [`TunnelManagerService`], [`ScpTransferService`], and
//!   [`SshKeyGeneratorService`].

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::RichText;
use frostssh_core::{
    AuthMethodType, HostKeyApprovalCallback, HostProfile, RemoteFileEntry, ResourceMonitorStatus,
    RuntimeCredentials, ScpTransferService, SessionConnectionState, SshConnectionFactory,
    SshKeyAlgorithm, SshKeyGeneratorService, TerminalEvent, TerminalSessionHandle,
    TransferCancelToken, TransferProtocol, TransferProgress, TunnelManagerService, TunnelProfile,
    TunnelRunState, TunnelType, VaultService, combine_remote_path, format_file_size,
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
use crate::theme::{FluentTokens, TerminalPalette, apply_app_theme, configure_terminal_fonts};
use crate::ui_kit::{icons, nav_item};
use crate::views;

/// Top-level pages selectable from the Windows 11 `NavigationView` left sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    /// Saved SSH host inventory and quick-connect launcher.
    Hosts,
    /// Multi-tab interactive SSH terminal workspace.
    Terminal,
    /// Dual-pane local/remote SCP & SFTP file transfer browser.
    Scp,
    /// Local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`) SSH tunnel manager.
    Tunnels,
    /// Encrypted SSH keys and stored password vault manager.
    Secrets,
    /// Application appearance, terminal defaults, known hosts, and transfer preferences.
    Settings,
    /// Version, build details, and licensing information.
    About,
}

/// Snapshot of a single local filesystem entry displayed in the left SCP browser pane.
#[derive(Debug, Clone)]
pub struct LocalFileItem {
    /// Entry file or directory name (final path component).
    pub name: String,
    /// Absolute local filesystem path.
    pub full_path: PathBuf,
    /// `true` for subdirectories, `false` for regular files.
    pub is_directory: bool,
    /// Human-readable size label (`"Folder"` or formatted byte count).
    pub size_display: String,
}

/// State for a single open interactive SSH terminal tab.
pub struct TerminalTab {
    /// Target host profile associated with this tab (saved or ad-hoc).
    pub host: HostProfile,
    /// Cached ephemeral credentials supplied at connect time, reused on reconnect.
    pub runtime_creds: Option<RuntimeCredentials>,
    /// Latest connection lifecycle state reported by `frostssh-core`.
    pub state: SessionConnectionState,
    /// Human-readable status bar text (e.g. `"Connected to user@host:22"` or error).
    pub status_line: String,
    /// Number of auto-started SSH tunnels currently attached to this terminal session.
    pub attached_tunnels: usize,
    /// Per-tab font size override adjusted with `Ctrl++` / `Ctrl+-`, or `None` for global default.
    pub font_size_override: Option<u16>,
    /// Async command handle used to send PTY input, resize notifications, and disconnect signals.
    pub handle: Option<TerminalSessionHandle>,
    /// Unbounded channel receiving PTY output and lifecycle events from the Tokio SSH task.
    pub events_rx: Option<mpsc::UnboundedReceiver<TerminalEvent>>,
    /// Latest remote CPU/memory/swap resource monitor status or telemetry snapshot.
    pub resource_monitor: ResourceMonitorStatus,
    /// Whether the UI has currently requested active resource monitoring on this tab's backend.
    pub resource_monitor_requested: bool,
    /// Latched when the remote host reports it does not expose Linux `/proc` stats, preventing
    /// repeated probes on tab switches until the user reconnects.
    pub resource_monitor_unsupported: bool,
    /// Pure-Rust VT100 terminal emulator widget rendering this tab's screen buffer.
    pub widget: TerminalEmulatorWidget,
}

/// Asynchronous events emitted by background Tokio SCP/SFTP tasks to the UI thread.
pub enum ScpUiEvent {
    /// Initial SSH/SFTP connection and home-directory listing completed.
    Connected {
        /// Target host profile UUID owning this SCP session.
        host_id: Uuid,
        /// Display name of the connected host.
        host_name: String,
        /// Initial resolved remote working directory.
        remote_dir: String,
        /// Whether the remote host supports the SFTP subsystem in addition to SCP.
        sftp_available: bool,
        /// Directory entries in `remote_dir`.
        entries: Vec<RemoteFileEntry>,
    },
    /// Remote SCP/SFTP session closed cleanly or dropped due to transport error.
    Disconnected {
        /// Target host profile UUID whose session closed.
        host_id: Uuid,
    },
    /// Remote directory listing completed after navigation or refresh.
    RemoteListed {
        /// Target host profile UUID whose directory was listed.
        host_id: Uuid,
        /// Canonicalized remote directory path returned by `ScpTransferService`.
        remote_dir: String,
        /// Entries inside `remote_dir`.
        entries: Vec<RemoteFileEntry>,
    },
    /// Incremental byte-progress tick emitted during an active upload or download.
    Progress {
        /// Target host profile UUID performing the transfer.
        host_id: Uuid,
        /// Progress snapshot for the active file.
        progress: TransferProgress,
    },
    /// Batch upload or download finished (or was cancelled by the user).
    TransferDone {
        /// Target host profile UUID whose transfer completed.
        host_id: Uuid,
        /// Final summary shown in the SCP status bar.
        status: String,
        /// Whether to reload the local directory listing on completion.
        refresh_local: bool,
        /// Whether to re-list the remote directory on completion.
        refresh_remote: bool,
    },
    /// Remote metadata mutation (`mkdir`, `rename`, `chmod`, `delete`) finished.
    OperationDone {
        /// Target host profile UUID where the operation completed.
        host_id: Uuid,
        /// Summary text shown in the SCP status bar.
        status: String,
        /// Whether to refresh the remote file pane.
        refresh_remote: bool,
    },
    /// Background SCP/SFTP operation failed; displayed both in status bar and modal alert.
    Error {
        /// Target host profile UUID where the error occurred.
        host_id: Uuid,
        /// Modal dialog title.
        title: String,
        /// Formatted error message.
        message: String,
    },
}

/// Independent SCP/SFTP connection and remote browser state for a single SSH host.
pub struct ScpHostSession {
    /// Target host profile UUID (`Uuid::nil()` for ad-hoc Quick Connect sessions).
    pub host_id: Uuid,
    /// Display name of the remote host.
    pub host_name: String,
    /// Shared async transfer service guarded by a Tokio mutex (one active operation at a time).
    pub service: Arc<tokio::sync::Mutex<ScpTransferService>>,
    /// Active transfer protocol (`TransferProtocol::Scp` or `TransferProtocol::Sftp`) for this host.
    pub protocol: TransferProtocol,
    /// Whether an SSH/SCP/SFTP connection is currently established for this host.
    pub connected: bool,
    /// Whether the connected server negotiated SFTP support.
    pub sftp_available: bool,
    /// Guards against overlapping connects, listings, transfers, or remote mutations on this host.
    pub busy: bool,
    /// Current remote working directory browsed on this host.
    pub remote_dir: String,
    /// Editable remote path bar buffer synchronized with `remote_dir`.
    pub remote_path_input: String,
    /// Remote directory entries returned by `ScpTransferService`.
    pub remote_entries: Vec<RemoteFileEntry>,
    /// Selected remote full paths in the right pane for this host.
    pub selected_remote: HashSet<String>,
    /// Primary status line rendered at the bottom of the SCP view when this host is active.
    pub status_text: String,
    /// Secondary transfer byte-count / percentage detail line for this host.
    pub detail_text: String,
    /// Normalized transfer progress bar fraction (`0.0..=1.0`).
    pub progress_fraction: f32,
    /// Cooperative cancellation handle for the currently running upload/download, if any.
    pub transfer_cancel: Option<TransferCancelToken>,
}

/// UI and background-service state for the dual-pane SCP/SFTP transfer workspace.
pub struct ScpPaneState {
    /// Active and connecting per-host SCP/SFTP sessions keyed by `HostProfile::id`.
    ///
    /// Keeping one [`ScpHostSession`] per host allows multiple SSH hosts to remain
    /// connected simultaneously and switch remote file trees immediately when
    /// changing the Target SSH Host selector.
    pub sessions: HashMap<Uuid, ScpHostSession>,
    /// Currently chosen host profile in the SCP connection toolbar.
    pub selected_host_id: Option<Uuid>,
    /// Active transfer protocol (`TransferProtocol::Scp` or `TransferProtocol::Sftp`).
    pub protocol: TransferProtocol,
    /// Current local working directory shown in the left pane.
    pub local_dir: PathBuf,
    /// Editable local path bar buffer synchronized with `local_dir`.
    pub local_path_input: String,
    /// Last default local directory setting applied, used to detect settings changes.
    pub applied_default_local_dir: PathBuf,
    /// Sorted local directory entries (folders first, then files).
    pub local_entries: Vec<LocalFileItem>,
    /// Selected local entry paths in the left pane.
    pub selected_local: HashSet<PathBuf>,
    /// Status text displayed when the currently selected host has no active session.
    pub idle_status_text: String,
    /// In-flight drag payload when dragging local items onto the remote pane.
    pub drag_local: Option<Vec<LocalFileItem>>,
    /// In-flight drag payload when dragging remote items onto the local pane: `(source_host_id, entries)`.
    pub drag_remote: Option<(Uuid, Vec<RemoteFileEntry>)>,
    /// Sender cloned into spawned Tokio tasks to deliver [`ScpUiEvent`] messages to the UI.
    pub events_tx: mpsc::UnboundedSender<ScpUiEvent>,
    /// Receiver drained non-blockingly each frame inside `FrostSshApp::poll_background_events`.
    pub events_rx: mpsc::UnboundedReceiver<ScpUiEvent>,
}

impl ScpPaneState {
    /// Returns the session for `selected_host_id`, if one is connecting or connected.
    pub fn active_session(&self) -> Option<&ScpHostSession> {
        self.selected_host_id.and_then(|id| self.sessions.get(&id))
    }

    /// Returns a mutable reference to the session for `selected_host_id`, if present.
    pub fn active_session_mut(&mut self) -> Option<&mut ScpHostSession> {
        self.selected_host_id
            .and_then(|id| self.sessions.get_mut(&id))
    }

    /// Returns `true` when `host_id` has an established SCP/SFTP session.
    pub fn is_host_connected(&self, host_id: Uuid) -> bool {
        self.sessions.get(&host_id).is_some_and(|s| s.connected)
    }

    /// Returns `true` when the currently selected target host has an established SCP/SFTP session.
    pub fn is_active_connected(&self) -> bool {
        self.active_session().is_some_and(|s| s.connected)
    }

    /// Returns `true` when the currently selected target host has an operation in flight.
    pub fn is_active_busy(&self) -> bool {
        self.active_session().is_some_and(|s| s.busy)
    }

    /// Counts how many remote hosts currently have established SCP/SFTP sessions.
    pub fn connected_sessions_count(&self) -> usize {
        self.sessions.values().filter(|s| s.connected).count()
    }

    /// Returns `true` if any per-host SCP/SFTP session currently has an operation in flight.
    pub fn any_session_busy(&self) -> bool {
        self.sessions.values().any(|s| s.busy)
    }

    /// Returns the status bar text for the currently selected host (or idle status).
    pub fn active_status_text(&self) -> &str {
        self.active_session()
            .map(|s| s.status_text.as_str())
            .unwrap_or(self.idle_status_text.as_str())
    }

    /// Returns the detail line text for the currently selected host.
    pub fn active_detail_text(&self) -> &str {
        self.active_session()
            .map(|s| s.detail_text.as_str())
            .unwrap_or("")
    }

    /// Returns the progress bar fraction for the currently selected host.
    pub fn active_progress_fraction(&self) -> f32 {
        self.active_session()
            .map(|s| s.progress_fraction)
            .unwrap_or(0.0)
    }
}

/// Main `eframe::App` state container for FrostSSH.
pub struct FrostSshApp {
    /// Shared multi-threaded Tokio runtime hosting all async SSH/SCP/tunnel tasks.
    pub rt: Arc<Runtime>,
    /// Thread-safe encrypted vault storing hosts, credentials, keys, tunnels, known hosts, and settings.
    pub vault: Arc<VaultService>,
    /// Factory constructing authenticated `russh` sessions with TOFU host-key verification.
    pub factory: Arc<SshConnectionFactory>,
    /// Key generator and private-key parser/validator from `frostssh-core`.
    pub keygen: SshKeyGeneratorService,
    /// Background SSH port-forwarding tunnel manager (`-L`, `-R`, `-D`).
    pub tunnel_manager: Arc<TunnelManagerService>,

    /// Currently active left-sidebar navigation page.
    pub active_page: NavPage,
    /// GPU texture handle for the bundled FrostSSH sidebar/about logo.
    pub logo_texture: Option<egui::TextureHandle>,

    // Hosts page state
    /// Quick-connect bar hostname/IP input.
    pub quick_host: String,
    /// Quick-connect bar SSH port input.
    pub quick_port: u16,
    /// Quick-connect bar username input.
    pub quick_user: String,
    /// Quick-connect bar `TERM` type input.
    pub quick_term: String,
    /// Live search query filtering saved hosts by name, hostname, group, or notes.
    pub hosts_search: String,

    /// Secrets page Pivot tab index (`0` = SSH Keys, `1` = Passwords).
    pub secrets_tab: usize,

    // Terminal workspace
    /// All open terminal tabs in tab-bar order.
    pub terminal_tabs: Vec<TerminalTab>,
    /// Index into `terminal_tabs` of the currently focused terminal tab.
    pub active_terminal_idx: usize,

    // SCP / SFTP workspace
    /// Dual-pane SCP/SFTP browser and transfer state.
    pub scp: ScpPaneState,

    // Modals & async prompts
    /// Currently open workspace modal dialog, if any.
    pub modal: Option<ActiveModal>,
    /// Whether the active-connections exit confirmation dialog is visible.
    pub show_exit_confirm: bool,
    /// Set to `true` after the user confirms exit so the follow-up `Close` viewport command is not intercepted again.
    allow_close: bool,
    /// Active runtime password/passphrase prompt, if a connection requires interactive secrets.
    pub pending_cred_prompt: Option<PendingCredentialPrompt>,
    /// Active TOFU host-key approval prompt awaiting user decision.
    pub pending_host_key: Option<PendingHostKeyPrompt>,
    /// Channel sender cloned into [`HostKeyApprovalCallback`] closures to forward prompts from Tokio.
    host_key_tx: mpsc::UnboundedSender<PendingHostKeyPrompt>,
    /// Channel receiver polled on the UI thread for incoming TOFU prompts.
    host_key_rx: mpsc::UnboundedReceiver<PendingHostKeyPrompt>,
    /// Channel sender used by background tasks (such as tunnel startup) to display modal error alerts.
    ui_notify_tx: mpsc::UnboundedSender<(String, String)>,
    /// Channel receiver polled on the UI thread for background `(title, body)` alerts.
    ui_notify_rx: mpsc::UnboundedReceiver<(String, String)>,
    /// Cached `egui::Context` handle cloned into async tasks to call `request_repaint()`.
    egui_ctx: Option<egui::Context>,
}

impl FrostSshApp {
    /// Initializes theme, fonts, `frostssh-core` services, async channels, and the
    /// default local SCP directory from persisted vault settings.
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
                sessions: HashMap::new(),
                selected_host_id: None,
                protocol: settings.default_transfer_protocol,
                local_dir: default_local.clone(),
                local_path_input: default_local.to_string_lossy().into_owned(),
                applied_default_local_dir: default_local.clone(),
                local_entries: Vec::new(),
                selected_local: HashSet::new(),
                idle_status_text: "Ready.".to_string(),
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

    /// Returns `true` while any modal, confirmation dialog, or async SSH prompt is visible.
    ///
    /// Used by the terminal view to suppress keyboard forwarding to the remote PTY
    /// while a dialog is capturing user input.
    pub fn has_blocking_modal(&self) -> bool {
        self.modal.is_some()
            || self.show_exit_confirm
            || self.pending_cred_prompt.is_some()
            || self.pending_host_key.is_some()
    }

    /// Counts currently live SSH connections across terminals, SCP/SFTP, and tunnels,
    /// returning `(active_terminals, active_scp_sessions, active_tunnels)`.
    fn active_connection_counts(&self) -> (usize, usize, usize) {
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
        let scp_sessions = self.scp.connected_sessions_count();
        let active_tunnels = self.tunnel_manager.active_count();
        (active_terminals, scp_sessions, active_tunnels)
    }

    /// Returns `true` if at least one terminal, SCP/SFTP session, or SSH tunnel is active.
    fn has_active_ssh_connections(&self) -> bool {
        let (terms, scp, tunnels) = self.active_connection_counts();
        terms > 0 || scp > 0 || tunnels > 0
    }

    /// Renders the exit confirmation modal triggered when the user attempts to close
    /// the window with active SSH connections.
    ///
    /// Confirming sets `allow_close = true` and re-sends `ViewportCommand::Close` so
    /// the next frame's close check permits the native window to exit cleanly.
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
                if scp > 0 {
                    let mut names: Vec<&str> = self
                        .scp
                        .sessions
                        .values()
                        .filter(|s| s.connected)
                        .map(|s| s.host_name.as_str())
                        .collect();
                    names.sort_unstable();
                    let plural = if scp == 1 { "session" } else { "sessions" };
                    ui.label(
                        RichText::new(format!(
                            "• {scp} active SCP/SFTP {plural} ({})",
                            names.join(", ")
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

    /// Opens a centered informational/error [`ActiveModal::Message`] dialog.
    pub fn show_message(&mut self, title: &str, body: &str) {
        self.modal = Some(ActiveModal::Message {
            title: title.to_string(),
            body: body.to_string(),
        });
    }

    /// Builds an async [`HostKeyApprovalCallback`] that bridges a background Tokio SSH
    /// handshake to the main UI thread via `host_key_tx` + a per-prompt `oneshot` channel.
    ///
    /// Calls `ctx.request_repaint()` immediately after enqueuing so the TOFU dialog
    /// appears without waiting for the next pointer/keyboard event.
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

    /// Initiates opening a terminal tab for `host`, prompting for runtime credentials
    /// first if `SshConnectionFactory` determines a password or key passphrase is missing.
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

    /// Spawns a new interactive SSH terminal session on the Tokio runtime, appends a
    /// [`TerminalTab`], focuses it, and switches navigation to [`NavPage::Terminal`].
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
        // `spawn_terminal_session` internally calls `tokio::spawn`, so enter the runtime context.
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
            resource_monitor: ResourceMonitorStatus::Disabled,
            resource_monitor_requested: false,
            resource_monitor_unsupported: false,
            widget,
        };

        self.terminal_tabs.push(tab);
        self.active_terminal_idx = self.terminal_tabs.len() - 1;
        self.active_page = NavPage::Terminal;
    }

    /// Disconnects any existing session on tab `idx` and spawns a fresh SSH session
    /// using the tab's saved host profile, cached runtime credentials, and current widget grid size.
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
        tab.resource_monitor = ResourceMonitorStatus::Disabled;
        tab.resource_monitor_requested = false;
        tab.resource_monitor_unsupported = false;
    }

    /// Disconnects and removes terminal tab `idx`, clamping `active_terminal_idx` in bounds.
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

    /// Returns `true` if `host_id` currently has an open connected terminal tab.
    pub fn is_host_connected_in_terminal(&self, host_id: Uuid) -> bool {
        self.terminal_tabs
            .iter()
            .any(|t| t.host.id == host_id && t.state == SessionConnectionState::Connected)
    }

    /// Looks up cached runtime credentials from a connected terminal tab for `host_id`, if any.
    fn cached_terminal_creds_for_host(&self, host_id: Uuid) -> Option<RuntimeCredentials> {
        self.terminal_tabs
            .iter()
            .find(|t| t.host.id == host_id && t.state == SessionConnectionState::Connected)
            .and_then(|t| t.runtime_creds.clone())
    }

    /// Switches the SCP Target SSH Host selection to `host`.
    ///
    /// - If `host` already has a connected or connecting SCP session, immediately switches the
    ///   remote browser pane to that host's session while keeping other connected hosts alive.
    /// - If `host` has no SCP session yet but is connected in an open Terminal tab, automatically
    ///   initiates an SCP connection (reusing cached terminal credentials when available) so the
    ///   remote file tree switches seamlessly to `host`.
    /// - Otherwise, displays `host` as disconnected ready for the user to click Connect.
    pub fn select_scp_host(&mut self, host: HostProfile) {
        self.scp.selected_host_id = Some(host.id);
        self.scp.drag_remote = None;

        if let Some(sess) = self.scp.sessions.get(&host.id) {
            self.scp.protocol = sess.protocol;
            return;
        }

        self.scp.protocol = host.preferred_transfer_protocol;
        if self.is_host_connected_in_terminal(host.id) {
            self.connect_selected_scp_host(host);
        } else {
            self.scp.idle_status_text = "Ready.".to_string();
        }
    }

    /// Switches to [`NavPage::Scp`], selects `host`, and either switches immediately to its
    /// existing SCP session or connects a new one (prompting for missing runtime credentials
    /// when not already cached on an open terminal tab).
    pub fn request_open_scp(&mut self, host: HostProfile) {
        self.active_page = NavPage::Scp;
        self.scp.selected_host_id = Some(host.id);
        self.scp.drag_remote = None;

        if let Some(sess) = self.scp.sessions.get(&host.id) {
            self.scp.protocol = sess.protocol;
            if sess.connected || sess.busy {
                return;
            }
        }

        self.scp.protocol = host.preferred_transfer_protocol;
        self.connect_selected_scp_host(host);
    }

    /// Connects an SCP/SFTP session for `host` using the currently selected `scp.protocol`,
    /// preserving any other connected hosts in `scp.sessions`.
    pub fn connect_selected_scp_host(&mut self, host: HostProfile) {
        if self
            .scp
            .sessions
            .get(&host.id)
            .is_some_and(|s| s.connected || s.busy)
        {
            return;
        }

        let cached_creds = self.cached_terminal_creds_for_host(host.id);
        let needs_pass = self.factory.needs_runtime_password(&host)
            && cached_creds
                .as_ref()
                .and_then(|c| c.password.as_ref())
                .is_none();
        let needs_key_pass = self.factory.needs_runtime_key_passphrase(&host)
            && cached_creds
                .as_ref()
                .and_then(|c| c.key_passphrase.as_ref())
                .is_none();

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
        self.connect_scp_with_creds(host, cached_creds);
    }

    /// Spawns a background Tokio task to connect a per-host `ScpTransferService` to `host`
    /// and list its initial remote working directory, posting results via `scp.events_tx`.
    fn connect_scp_with_creds(
        &mut self,
        host: HostProfile,
        runtime_creds: Option<RuntimeCredentials>,
    ) {
        let host_id = host.id;
        if self.scp.sessions.get(&host_id).is_some_and(|s| s.busy) {
            return;
        }

        let service = Arc::new(tokio::sync::Mutex::new(ScpTransferService::new(
            self.factory.clone(),
        )));
        let protocol = self.scp.protocol;
        let session = ScpHostSession {
            host_id,
            host_name: host.name.clone(),
            service: service.clone(),
            protocol,
            connected: false,
            sftp_available: false,
            busy: true,
            remote_dir: "/".to_string(),
            remote_path_input: String::new(),
            remote_entries: Vec::new(),
            selected_remote: HashSet::new(),
            status_text: format!("Connecting to {}...", host.endpoint_display()),
            detail_text: String::new(),
            progress_fraction: 0.0,
            transfer_cancel: None,
        };
        self.scp.sessions.insert(host_id, session);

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
                                host_id,
                                host_name,
                                remote_dir: dir,
                                sftp_available: sftp_avail,
                                entries,
                            });
                        }
                        Err(err) => {
                            let _ = tx.send(ScpUiEvent::Connected {
                                host_id,
                                host_name,
                                remote_dir: dir,
                                sftp_available: sftp_avail,
                                entries: Vec::new(),
                            });
                            let _ = tx.send(ScpUiEvent::Error {
                                host_id,
                                title: "Remote Listing Error".to_string(),
                                message: format!("{err:#}"),
                            });
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(ScpUiEvent::Error {
                        host_id,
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

    /// Disconnects the currently selected SCP/SFTP host session asynchronously.
    pub fn scp_disconnect(&mut self) {
        if let Some(host_id) = self.scp.selected_host_id {
            self.scp_disconnect_host(host_id);
        }
    }

    /// Disconnects the specified host's SCP/SFTP session asynchronously and emits
    /// [`ScpUiEvent::Disconnected`].
    pub fn scp_disconnect_host(&mut self, host_id: Uuid) {
        let Some(sess) = self.scp.sessions.get_mut(&host_id) else {
            return;
        };
        if let Some(ref cancel) = sess.transfer_cancel {
            cancel.cancel();
        }
        let service = sess.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();
        self.rt.spawn(async move {
            let mut svc = service.lock().await;
            svc.disconnect().await;
            let _ = tx.send(ScpUiEvent::Disconnected { host_id });
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    /// Lists remote directory `path` on the currently selected connected host.
    pub fn scp_list_remote(&mut self, path: String) {
        if let Some(host_id) = self.scp.selected_host_id {
            self.scp_list_remote_for_host(host_id, path);
        }
    }

    /// Lists remote directory `path` asynchronously for `host_id` if connected and idle.
    fn scp_list_remote_for_host(&mut self, host_id: Uuid, path: String) {
        let Some(sess) = self.scp.sessions.get_mut(&host_id) else {
            return;
        };
        if !sess.connected || sess.busy {
            return;
        }
        sess.busy = true;
        sess.status_text = format!("Listing {path}...");
        let service = sess.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let mut svc = service.lock().await;
            match svc.list_remote_directory(&path).await {
                Ok(entries) => {
                    let cur = svc.current_remote_directory().to_string();
                    let _ = tx.send(ScpUiEvent::RemoteListed {
                        host_id,
                        remote_dir: cur,
                        entries,
                    });
                }
                Err(err) => {
                    let _ = tx.send(ScpUiEvent::Error {
                        host_id,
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

    /// Signals cooperative cancellation on the currently selected host's active transfer, if any.
    pub fn scp_cancel_transfer(&mut self) {
        if let Some(sess) = self.scp.active_session_mut()
            && let Some(ref cancel) = sess.transfer_cancel
        {
            cancel.cancel();
            sess.status_text = "Cancelling transfer...".to_string();
        }
    }

    /// Uploads a batch of local files and/or recursive directories to the currently selected
    /// host's remote directory using the selected transfer protocol.
    pub fn scp_upload_items(&mut self, items: Vec<LocalFileItem>) {
        if items.is_empty() {
            return;
        }
        let Some(host_id) = self.scp.selected_host_id else {
            return;
        };
        let proto = self.scp.protocol;
        let Some(sess) = self.scp.sessions.get_mut(&host_id) else {
            return;
        };
        if !sess.connected || sess.busy {
            return;
        }
        let cancel_tok = TransferCancelToken::new();
        sess.busy = true;
        sess.protocol = proto;
        sess.progress_fraction = 0.0;
        sess.detail_text.clear();
        sess.transfer_cancel = Some(cancel_tok.clone());
        let remote_dir = sess.remote_dir.clone();
        let service = sess.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let svc = service.lock().await;
            let count = items.len();
            let mut cb = |p: TransferProgress| {
                let _ = tx.send(ScpUiEvent::Progress {
                    host_id,
                    progress: p,
                });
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
                        host_id,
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
                        host_id,
                        status: "Upload cancelled.".to_string(),
                        refresh_local: false,
                        refresh_remote: still_connected,
                    });
                }
                Err(err) => {
                    if !still_connected {
                        let _ = tx.send(ScpUiEvent::Disconnected { host_id });
                    }
                    let _ = tx.send(ScpUiEvent::Error {
                        host_id,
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

    /// Downloads a batch of remote files and/or recursive directories from `host_id` into
    /// `scp.local_dir` using the active transfer protocol.
    pub fn scp_download_items_from_host(&mut self, host_id: Uuid, items: Vec<RemoteFileEntry>) {
        if items.is_empty() {
            return;
        }
        let proto = self.scp.protocol;
        let local_dir = self.scp.local_dir.clone();
        let Some(sess) = self.scp.sessions.get_mut(&host_id) else {
            return;
        };
        if !sess.connected || sess.busy {
            return;
        }
        let cancel_tok = TransferCancelToken::new();
        sess.busy = true;
        sess.protocol = proto;
        sess.progress_fraction = 0.0;
        sess.detail_text.clear();
        sess.transfer_cancel = Some(cancel_tok.clone());
        let service = sess.service.clone();
        let tx = self.scp.events_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.rt.spawn(async move {
            let svc = service.lock().await;
            let count = items.len();
            let mut cb = |p: TransferProgress| {
                let _ = tx.send(ScpUiEvent::Progress {
                    host_id,
                    progress: p,
                });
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
                        host_id,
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
                        host_id,
                        status: "Download cancelled.".to_string(),
                        refresh_local: true,
                        refresh_remote: false,
                    });
                }
                Err(err) => {
                    if !still_connected {
                        let _ = tx.send(ScpUiEvent::Disconnected { host_id });
                    }
                    let _ = tx.send(ScpUiEvent::Error {
                        host_id,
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

    /// Synchronously enumerates local directory `path`, sorting folders before files
    /// case-insensitively, and updates the left SCP browser pane state.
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
                let msg = format!("Local directory error: {err}");
                if let Some(sess) = self.scp.active_session_mut() {
                    sess.status_text = msg;
                } else {
                    self.scp.idle_status_text = msg;
                }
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

    /// Starts or stops `tunnel` depending on its live [`TunnelRunState`].
    ///
    /// Starting a stopped tunnel checks whether its associated [`HostProfile`] requires
    /// interactive credentials and shows [`PendingCredentialPrompt`] when needed.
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

    /// Spawns a background task to launch `tunnel` via [`TunnelManagerService`], routing
    /// any startup failure to `ui_notify_tx` for display in a modal message dialog.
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

    /// Drains all Tokio-to-UI channels non-blockingly at the beginning of each `egui` frame:
    /// 1. Pending TOFU host-key prompts (`host_key_rx`).
    /// 2. Background error/status alerts (`ui_notify_rx`).
    /// 3. Per-tab terminal PTY output & connection state events (`TerminalTab::events_rx`).
    /// 4. SCP/SFTP listing, progress, and completion events (`scp.events_rx`).
    ///
    /// Schedules a 50ms timer repaint whenever any terminal, transfer, or tunnel is active
    /// so UI updates stay smooth even when the window has no pointer/keyboard activity.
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
        let active_palette =
            TerminalPalette::by_name(&self.vault.get_settings().terminal_theme);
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
                            tab.widget.set_palette_colors(
                                active_palette.foreground,
                                active_palette.background,
                            );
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
                            } else if st == SessionConnectionState::Disconnected
                                || st == SessionConnectionState::Error
                            {
                                if st == SessionConnectionState::Disconnected {
                                    tab.status_line = "Disconnected.".to_string();
                                }
                                tab.resource_monitor = ResourceMonitorStatus::Disabled;
                                tab.resource_monitor_requested = false;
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
                        TerminalEvent::ResourceMonitorUpdated(status) => {
                            if matches!(status, ResourceMonitorStatus::Unsupported) {
                                tab.resource_monitor_unsupported = true;
                                tab.resource_monitor_requested = false;
                            }
                            tab.resource_monitor = status;
                        }
                    }
                }
            }
        }

        // Ensure only the currently active connected terminal tab polls remote resources when
        // the monitor bar is enabled and the user is viewing the Terminal workspace.
        let monitor_enabled = self.vault.get_settings().show_terminal_resource_monitor;
        let on_terminal_page = self.active_page == NavPage::Terminal;
        for (idx, tab) in self.terminal_tabs.iter_mut().enumerate() {
            let should_run = monitor_enabled
                && on_terminal_page
                && idx == self.active_terminal_idx
                && tab.state == SessionConnectionState::Connected
                && !tab.resource_monitor_unsupported;
            if should_run != tab.resource_monitor_requested {
                tab.resource_monitor_requested = should_run;
                if let Some(ref handle) = tab.handle {
                    handle.set_resource_monitor(should_run);
                }
                if !should_run && !tab.resource_monitor_unsupported {
                    tab.resource_monitor = ResourceMonitorStatus::Disabled;
                }
            }
        }

        // Poll SCP/SFTP events
        let mut refresh_remote_after: Vec<(Uuid, String)> = Vec::new();
        let mut refresh_local_after = false;

        while let Ok(ev) = self.scp.events_rx.try_recv() {
            match ev {
                ScpUiEvent::Connected {
                    host_id,
                    host_name,
                    remote_dir,
                    sftp_available,
                    entries,
                } => {
                    if let Some(sess) = self.scp.sessions.get_mut(&host_id) {
                        sess.busy = false;
                        sess.connected = true;
                        sess.sftp_available = sftp_available;
                        sess.host_name = host_name;
                        sess.remote_dir = remote_dir.clone();
                        sess.remote_path_input = remote_dir;
                        sess.remote_entries = entries;
                        sess.selected_remote.clear();
                        sess.status_text = "Connected.".to_string();
                        sess.progress_fraction = 0.0;
                    }
                }
                ScpUiEvent::Disconnected { host_id } => {
                    self.scp.sessions.remove(&host_id);
                    if self
                        .scp
                        .drag_remote
                        .as_ref()
                        .is_some_and(|(drag_host, _)| *drag_host == host_id)
                    {
                        self.scp.drag_remote = None;
                    }
                    if self.scp.selected_host_id == Some(host_id) {
                        self.scp.idle_status_text = "Disconnected.".to_string();
                    }
                }
                ScpUiEvent::RemoteListed {
                    host_id,
                    remote_dir,
                    entries,
                } => {
                    if let Some(sess) = self.scp.sessions.get_mut(&host_id) {
                        sess.busy = false;
                        sess.remote_dir = remote_dir.clone();
                        sess.remote_path_input = remote_dir;
                        sess.remote_entries = entries;
                        sess.selected_remote.clear();
                        sess.status_text = "Ready.".to_string();
                    }
                }
                ScpUiEvent::Progress {
                    host_id,
                    progress: p,
                } => {
                    if let Some(sess) = self.scp.sessions.get_mut(&host_id) {
                        let verb = if p.is_upload { "Uploading" } else { "Downloading" };
                        sess.progress_fraction = (p.percentage() / 100.0) as f32;
                        sess.status_text =
                            format!("{verb} ({}): {}", sess.protocol.label(), p.file_name);
                        sess.detail_text = format!(
                            "{} / {} ({:.0}%)",
                            format_file_size(p.bytes_transferred),
                            format_file_size(p.total_bytes),
                            p.percentage()
                        );
                    }
                }
                ScpUiEvent::TransferDone {
                    host_id,
                    status,
                    refresh_local,
                    refresh_remote,
                } => {
                    if let Some(sess) = self.scp.sessions.get_mut(&host_id) {
                        sess.busy = false;
                        sess.transfer_cancel = None;
                        sess.status_text = status;
                        if !sess.status_text.contains("cancelled") {
                            sess.progress_fraction = 1.0;
                        }
                        if refresh_remote {
                            refresh_remote_after.push((host_id, sess.remote_dir.clone()));
                        }
                    }
                    if refresh_local {
                        refresh_local_after = true;
                    }
                }
                ScpUiEvent::OperationDone {
                    host_id,
                    status,
                    refresh_remote,
                } => {
                    if let Some(sess) = self.scp.sessions.get_mut(&host_id) {
                        sess.busy = false;
                        sess.status_text = status;
                        if refresh_remote {
                            refresh_remote_after.push((host_id, sess.remote_dir.clone()));
                        }
                    }
                }
                ScpUiEvent::Error {
                    host_id,
                    title,
                    message,
                } => {
                    let remove_session = if let Some(sess) = self.scp.sessions.get_mut(&host_id) {
                        sess.busy = false;
                        sess.transfer_cancel = None;
                        sess.status_text = format!("Error: {message}");
                        !sess.connected
                    } else {
                        false
                    };
                    if remove_session {
                        self.scp.sessions.remove(&host_id);
                        if self.scp.selected_host_id == Some(host_id) {
                            self.scp.idle_status_text = format!("Error: {message}");
                        }
                    }
                    self.show_message(&title, &message);
                }
            }
        }

        // Defer local/remote directory refreshes until after `events_rx` borrow ends.
        if refresh_local_after {
            let dir = self.scp.local_dir.clone();
            self.load_local_directory(dir);
        }
        for (host_id, rdir) in refresh_remote_after {
            self.scp_list_remote_for_host(host_id, rdir);
        }

        // Keep frames ticking at ~20 FPS while background SSH activity is live.
        if any_terminal_active
            || self.scp.any_session_busy()
            || self.tunnel_manager.active_count() > 0
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
    }

    // --- Modal Renderer & Dispatch ---

    /// Renders whichever [`ActiveModal`] is currently open and dispatches its submit/save
    /// action upon confirmation.
    ///
    /// Uses `Option::take()` to temporarily detach `self.modal` from `self`: this lets
    /// `egui::Window::show` closures mutably borrow form state while still allowing
    /// vault writes, session launches, and follow-up message dialogs on `&mut self`
    /// immediately after the window closure returns.
    fn render_active_modal(&mut self, ctx: &egui::Context) {
        // Temporarily take ownership of `modal` to satisfy Rust's borrow checker inside `egui` closures.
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

        // Re-insert the modal if it stays open, or replace it with a follow-up alert.
        if let Some((title, body)) = follow_up_msg {
            self.show_message(&title, &body);
        } else if keep_open {
            self.modal = Some(modal);
        }
    }

    /// Executes a confirmed destructive action emitted by [`ActiveModal::Confirm`],
    /// updating the vault, local filesystem, or connected remote host accordingly.
    fn execute_confirm_action(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::DeleteHost(id) => {
                if self.scp.sessions.contains_key(&id) {
                    self.scp_disconnect_host(id);
                }
                if self.scp.selected_host_id == Some(id) {
                    self.scp.selected_host_id = None;
                }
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
            ConfirmAction::DeleteRemoteEntries(host_id, entries) => {
                let Some(sess) = self.scp.sessions.get_mut(&host_id) else {
                    return;
                };
                if !sess.connected || sess.busy {
                    return;
                }
                sess.busy = true;
                let service = sess.service.clone();
                let tx = self.scp.events_tx.clone();
                let ctx = self.egui_ctx.clone();
                self.rt.spawn(async move {
                    let svc = service.lock().await;
                    for entry in entries {
                        if let Err(err) = svc.delete_remote_entry(&entry).await {
                            let _ = tx.send(ScpUiEvent::Error {
                                host_id,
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
                        host_id,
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

    /// Executes a submitted single-line input action emitted by [`ActiveModal::TextInput`]
    /// (local/remote folder creation, rename, or remote POSIX `chmod`).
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
            TextInputAction::NewRemoteFolder(host_id) => {
                if let Some(sess) = self.scp.sessions.get_mut(&host_id)
                    && sess.connected
                    && !sess.busy
                {
                    sess.busy = true;
                    let target = combine_remote_path(&sess.remote_dir, &value);
                    let service = sess.service.clone();
                    let tx = self.scp.events_tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.rt.spawn(async move {
                        let svc = service.lock().await;
                        match svc.create_remote_directory(&target).await {
                            Ok(()) => {
                                let _ = tx.send(ScpUiEvent::OperationDone {
                                    host_id,
                                    status: format!("Created remote folder {target}."),
                                    refresh_remote: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(ScpUiEvent::Error {
                                    host_id,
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
            TextInputAction::RenameRemote(host_id, entry) => {
                if let Some(sess) = self.scp.sessions.get_mut(&host_id)
                    && sess.connected
                    && !sess.busy
                {
                    sess.busy = true;
                    let new_path = combine_remote_path(&sess.remote_dir, &value);
                    let service = sess.service.clone();
                    let tx = self.scp.events_tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.rt.spawn(async move {
                        let svc = service.lock().await;
                        match svc.rename_remote_entry(&entry.full_path, &new_path).await {
                            Ok(()) => {
                                let _ = tx.send(ScpUiEvent::OperationDone {
                                    host_id,
                                    status: format!("Renamed to {value}."),
                                    refresh_remote: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(ScpUiEvent::Error {
                                    host_id,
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
            TextInputAction::ChmodRemote(host_id, entry) => {
                if let Some(sess) = self.scp.sessions.get_mut(&host_id)
                    && sess.connected
                    && !sess.busy
                {
                    sess.busy = true;
                    let service = sess.service.clone();
                    let tx = self.scp.events_tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.rt.spawn(async move {
                        let svc = service.lock().await;
                        match svc.change_remote_permissions(&entry.full_path, &value).await {
                            Ok(()) => {
                                let _ = tx.send(ScpUiEvent::OperationDone {
                                    host_id,
                                    status: format!(
                                        "Updated permissions of {} to {value}.",
                                        entry.name
                                    ),
                                    refresh_remote: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(ScpUiEvent::Error {
                                    host_id,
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
    /// Per-frame `egui` update loop: polls Tokio channels, guards window close against
    /// active SSH sessions, renders the Windows 11 sidebar + active page, and overlays
    /// global modals (workspace dialog, credential prompt, TOFU prompt, exit confirmation).
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.egui_ctx = Some(ctx.clone());
        self.poll_background_events(ctx);

        // Intercept OS window close requests while any SSH connection is active:
        // cancel the pending close via `ViewportCommand::CancelClose` and display the
        // confirmation modal. Once the user confirms, `allow_close` becomes `true` and
        // the modal re-emits `ViewportCommand::Close`, bypassing this guard.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            if self.has_active_ssh_connections() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.show_exit_confirm = true;
            }
        }

        let term_count = self.terminal_tabs.len();
        let scp_count = self.scp.connected_sessions_count();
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
                    (
                        NavPage::Scp,
                        icons::TRANSFER,
                        "SCP Transfer",
                        (scp_count > 0).then_some(scp_count),
                    ),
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

    /// Gracefully disconnects all open terminal sessions, the SCP/SFTP transport, and
    /// every active SSH port-forwarding tunnel before the process exits.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        for tab in self.terminal_tabs.drain(..) {
            if let Some(handle) = tab.handle {
                handle.disconnect();
            }
        }

        // Block on the shared Tokio runtime briefly so remote SSH channels receive clean disconnects.
        let scp_services: Vec<Arc<tokio::sync::Mutex<ScpTransferService>>> = self
            .scp
            .sessions
            .values()
            .map(|s| s.service.clone())
            .collect();
        let tm = self.tunnel_manager.clone();
        self.rt.block_on(async move {
            for scp in scp_services {
                let mut svc = scp.lock().await;
                svc.disconnect().await;
            }
            tm.stop_all().await;
        });
    }
}

// --- OS Utility Helpers ---

/// Copies `text` to the system clipboard using `arboard`, silently ignoring clipboard errors.
pub fn copy_to_clipboard(text: &str) {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text.to_string());
    }
}

/// Reads plain text from the system clipboard via `arboard`, returning `None` if unavailable.
pub fn paste_from_clipboard() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

/// Opens a local file or directory with the operating system's default application.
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

/// Opens the platform file manager with `path` highlighted (Windows Explorer `/select,`
/// on Windows, or the parent directory via `xdg-open` on Unix).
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

/// Prompts the user to pick a target directory and writes both `<safe_name>` (private key)
/// and `<safe_name>.pub` (OpenSSH public key) to disk.
///
/// Sanitizes Windows-invalid filename characters before writing and returns a user-facing
/// status summary, or `None` if the folder picker was cancelled.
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

/// Decodes the embedded application PNG logo and uploads it as an `egui` GPU texture.
fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let bytes = include_bytes!("../../../../FrostSSH/Assets/Square150x150Logo.scale-200.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("frostssh_logo", color_image, egui::TextureOptions::LINEAR))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_app() -> FrostSshApp {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let temp_path = std::env::temp_dir().join(format!(
            "frostssh_scp_switch_test_{}.json",
            Uuid::new_v4()
        ));
        let vault = Arc::new(VaultService::new(Some(temp_path), None));
        let factory = Arc::new(SshConnectionFactory::new(vault.clone()));
        let tunnel_manager = Arc::new(TunnelManagerService::new(vault.clone(), factory.clone()));
        let (scp_tx, scp_rx) = mpsc::unbounded_channel();
        let (hk_tx, hk_rx) = mpsc::unbounded_channel();
        let (notify_tx, notify_rx) = mpsc::unbounded_channel();

        FrostSshApp {
            rt,
            vault,
            factory,
            keygen: SshKeyGeneratorService::new(),
            tunnel_manager,
            active_page: NavPage::Scp,
            logo_texture: None,
            quick_host: String::new(),
            quick_port: 22,
            quick_user: "root".to_string(),
            quick_term: "xterm-256color".to_string(),
            hosts_search: String::new(),
            secrets_tab: 0,
            terminal_tabs: Vec::new(),
            active_terminal_idx: 0,
            scp: ScpPaneState {
                sessions: HashMap::new(),
                selected_host_id: None,
                protocol: TransferProtocol::Scp,
                local_dir: PathBuf::from("."),
                local_path_input: ".".to_string(),
                applied_default_local_dir: PathBuf::from("."),
                local_entries: Vec::new(),
                selected_local: HashSet::new(),
                idle_status_text: "Ready.".to_string(),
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
            egui_ctx: None,
        }
    }

    fn make_remote_file(dir: &str, name: &str) -> RemoteFileEntry {
        RemoteFileEntry {
            name: name.to_string(),
            full_path: format!("{dir}/{name}"),
            is_directory: false,
            size_bytes: 128,
            modified_at: None,
            permissions: "-rw-r--r--".to_string(),
        }
    }

    fn insert_connected_session(
        app: &mut FrostSshApp,
        host: &HostProfile,
        remote_dir: &str,
        files: &[&str],
        proto: TransferProtocol,
    ) {
        let entries = files
            .iter()
            .map(|f| make_remote_file(remote_dir, f))
            .collect();
        app.scp.sessions.insert(
            host.id,
            ScpHostSession {
                host_id: host.id,
                host_name: host.name.clone(),
                service: Arc::new(tokio::sync::Mutex::new(ScpTransferService::new(
                    app.factory.clone(),
                ))),
                protocol: proto,
                connected: true,
                sftp_available: true,
                busy: false,
                remote_dir: remote_dir.to_string(),
                remote_path_input: remote_dir.to_string(),
                remote_entries: entries,
                selected_remote: HashSet::new(),
                status_text: "Connected.".to_string(),
                detail_text: String::new(),
                progress_fraction: 0.0,
                transfer_cancel: None,
            },
        );
    }

    #[test]
    fn switching_between_connected_scp_hosts_switches_remote_file_tree() {
        let mut app = make_test_app();

        let host_a = HostProfile {
            id: Uuid::new_v4(),
            name: "kestra.frost.local".to_string(),
            hostname: "kestra.frost.local".to_string(),
            preferred_transfer_protocol: TransferProtocol::Scp,
            ..Default::default()
        };
        let host_b = HostProfile {
            id: Uuid::new_v4(),
            name: "pi-hole.frost.local".to_string(),
            hostname: "pi-hole.frost.local".to_string(),
            preferred_transfer_protocol: TransferProtocol::Sftp,
            ..Default::default()
        };
        let host_c = HostProfile {
            id: Uuid::new_v4(),
            name: "unconnected.local".to_string(),
            hostname: "unconnected.local".to_string(),
            preferred_transfer_protocol: TransferProtocol::Scp,
            ..Default::default()
        };

        insert_connected_session(
            &mut app,
            &host_a,
            "/home/kestra",
            &["alpha.txt", "docker-compose.yml"],
            TransferProtocol::Scp,
        );
        insert_connected_session(
            &mut app,
            &host_b,
            "/etc/pihole",
            &["pihole.toml", "gravity.db"],
            TransferProtocol::Sftp,
        );

        // Select Host A -> active remote tree belongs to Host A.
        app.select_scp_host(host_a.clone());
        assert!(app.scp.is_active_connected());
        assert_eq!(app.scp.protocol, TransferProtocol::Scp);
        let sess_a = app.scp.active_session().unwrap();
        assert_eq!(sess_a.host_name, "kestra.frost.local");
        assert_eq!(sess_a.remote_dir, "/home/kestra");
        assert_eq!(
            sess_a
                .remote_entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha.txt", "docker-compose.yml"]
        );

        // Switch to Host B -> active remote tree immediately switches to Host B while Host A stays connected.
        app.select_scp_host(host_b.clone());
        assert!(app.scp.is_active_connected());
        assert_eq!(app.scp.connected_sessions_count(), 2);
        assert_eq!(app.scp.protocol, TransferProtocol::Sftp);
        let sess_b = app.scp.active_session().unwrap();
        assert_eq!(sess_b.host_name, "pi-hole.frost.local");
        assert_eq!(sess_b.remote_dir, "/etc/pihole");
        assert_eq!(
            sess_b
                .remote_entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["pihole.toml", "gravity.db"]
        );

        // Switch to disconnected Host C -> active view is disconnected, but A & B stay connected.
        app.select_scp_host(host_c.clone());
        assert!(!app.scp.is_active_connected());
        assert!(app.scp.active_session().is_none());
        assert_eq!(app.scp.connected_sessions_count(), 2);

        // Switch back to Host A -> Host A's remote file tree is still intact.
        app.select_scp_host(host_a.clone());
        assert!(app.scp.is_active_connected());
        let sess_a_again = app.scp.active_session().unwrap();
        assert_eq!(sess_a_again.remote_dir, "/home/kestra");
        assert_eq!(sess_a_again.remote_entries.len(), 2);

        // Background RemoteListed event for Host B updates only Host B without disturbing Host A.
        app.scp
            .events_tx
            .send(ScpUiEvent::RemoteListed {
                host_id: host_b.id,
                remote_dir: "/var/log".to_string(),
                entries: vec![make_remote_file("/var/log", "pihole.log")],
            })
            .unwrap();
        let ctx = egui::Context::default();
        app.poll_background_events(&ctx);

        assert_eq!(app.scp.active_session().unwrap().remote_dir, "/home/kestra");
        assert_eq!(app.scp.sessions[&host_b.id].remote_dir, "/var/log");
        assert_eq!(app.scp.sessions[&host_b.id].remote_entries[0].name, "pihole.log");

        // Disconnecting Host B leaves Host A connected and active.
        app.scp
            .events_tx
            .send(ScpUiEvent::Disconnected { host_id: host_b.id })
            .unwrap();
        app.poll_background_events(&ctx);
        assert_eq!(app.scp.connected_sessions_count(), 1);
        assert!(app.scp.is_active_connected());
        assert_eq!(app.scp.active_session().unwrap().host_id, host_a.id);
    }
}
