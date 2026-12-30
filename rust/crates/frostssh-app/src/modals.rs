//! Modal dialog state machines, async prompt bridges, and reusable editor form builders.
//!
//! This module separates modal data/rendering primitives from the central dispatch
//! loop in [`crate::app::FrostSshApp`]. It covers three categories of dialogs:
//! - **Async SSH handshake prompts**: [`PendingHostKeyPrompt`] (TOFU host-key
//!   verification bridged from Tokio back to the UI via a `oneshot::Sender<bool>`)
//!   and [`PendingCredentialPrompt`] (interactive password / key-passphrase entry).
//! - **Workspace CRUD and utility dialogs**: [`ActiveModal`], [`ConfirmAction`],
//!   [`TextInputAction`], and the form state structs for hosts, credentials, SSH
//!   key generation/import, tunnels, and quick terminal sessions.
//! - **Shared form widgets**: [`term_selector_ui`] and [`render_host_editor_fields`].

use frostssh_core::{
    AuthMethodType, HostKeyPromptInfo, HostProfile, RuntimeCredentials, SshKeyAlgorithm,
    StoredCredential, StoredSshKey, TerminalTypeCatalog, TransferProtocol, TunnelProfile,
    TunnelType,
};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::theme::{STATUS_ORANGE, STATUS_RED};

/// Pending TOFU host key approval request awaiting user confirmation in the UI.
///
/// Sent over an unbounded channel from a background Tokio SSH handshake task
/// (via [`frostssh_core::HostKeyApprovalCallback`]). The SSH connection remains
/// suspended until the UI resolves [`Self::responder`] with `true` (trust & pin)
/// or `false` (reject).
pub struct PendingHostKeyPrompt {
    /// Host, algorithm, SHA-256 fingerprint, and mismatch details reported by `frostssh-core`.
    pub info: HostKeyPromptInfo,
    /// One-shot channel completing the suspended SSH handshake callback.
    pub responder: oneshot::Sender<bool>,
}

/// Pending runtime credential prompt (password and/or SSH key passphrase).
///
/// Shown before spawning an SSH terminal, SCP/SFTP session, or port-forwarding
/// tunnel whenever [`frostssh_core::SshConnectionFactory`] indicates that the
/// target host requires a secret not stored in the encrypted vault.
pub struct PendingCredentialPrompt {
    /// Host profile currently being authenticated against.
    pub host: HostProfile,
    /// Whether the user must supply an SSH login password.
    pub needs_password: bool,
    /// Whether the user must supply a passphrase to decrypt the selected private key.
    pub needs_key_passphrase: bool,
    /// Ephemeral password buffer bound to the masked `TextEdit`.
    pub password_input: String,
    /// Ephemeral key-passphrase buffer bound to the masked `TextEdit`.
    pub passphrase_input: String,
    /// Operation to resume once the user submits credentials.
    pub target: CredentialPromptTarget,
}

/// Identifies which SSH subsystem initiated a [`PendingCredentialPrompt`].
#[derive(Debug, Clone)]
pub enum CredentialPromptTarget {
    /// Open a new interactive terminal tab to the host.
    OpenTerminal,
    /// Connect the dual-pane SCP/SFTP browser to the host.
    ConnectScp,
    /// Start the specified SSH port-forwarding tunnel through the host.
    StartTunnel(TunnelProfile),
}

/// Active modal dialog state rendered above the main workspace.
///
/// Only one [`ActiveModal`] is active at a time in [`crate::app::FrostSshApp::modal`].
pub enum ActiveModal {
    /// Simple informational or error alert dialog with OK and Copy buttons.
    Message {
        /// Window title displayed in the dialog header.
        title: String,
        /// Wrapped message text (also copied verbatim when clicking Copy).
        body: String,
    },
    /// Destructive or irreversible action confirmation dialog.
    Confirm {
        /// Window title displayed in the dialog header.
        title: String,
        /// Explanation of what will be deleted or cleared.
        body: String,
        /// Label for the primary confirmation button (e.g. `"Delete"`).
        confirm_label: String,
        /// Deferred action dispatched upon confirmation.
        action: ConfirmAction,
    },
    /// Single-line text input dialog (folder creation, rename, `chmod`).
    TextInput {
        /// Window title displayed in the dialog header.
        title: String,
        /// Prompt label shown above the input field.
        label: String,
        /// Editable input value initialized by the caller.
        value: String,
        /// Deferred action dispatched when submitted with a non-empty value.
        action: TextInputAction,
    },
    /// Create or edit a saved [`HostProfile`].
    HostEditor(HostEditorState),
    /// Create or edit a vault [`StoredCredential`].
    CredentialEditor(CredentialEditorState),
    /// Generate a new Ed25519 / RSA / ECDSA SSH key pair.
    KeyGenerator(KeyGeneratorState),
    /// Import an existing PEM / OpenSSH / PKCS#8 / PuTTY PPK private key into the vault.
    ImportKey(ImportKeyState),
    /// Create or edit a saved [`TunnelProfile`].
    TunnelEditor(TunnelEditorState),
    /// Ad-hoc or saved-host quick terminal launcher from the Terminal view.
    QuickSession(QuickSessionState),
}

/// Deferred destructive or batch action confirmed through [`ActiveModal::Confirm`].
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    /// Delete a saved SSH host profile from the vault by UUID.
    DeleteHost(Uuid),
    /// Delete a stored password credential from the vault by UUID.
    DeleteCredential(Uuid),
    /// Delete a stored SSH key pair from the vault by UUID.
    DeleteSshKey(Uuid),
    /// Stop (if running) and delete a saved SSH tunnel profile by UUID.
    DeleteTunnel(Uuid),
    /// Wipe all pinned TOFU fingerprints from the vault's known-hosts table.
    ClearKnownHosts,
    /// Permanently delete one or more local files/directories in the SCP browser.
    DeleteLocalPaths(Vec<std::path::PathBuf>),
    /// Permanently delete one or more remote entries on the specified connected SCP/SFTP host.
    DeleteRemoteEntries(Uuid, Vec<frostssh_core::RemoteFileEntry>),
}

/// Deferred filesystem action submitted through [`ActiveModal::TextInput`].
#[derive(Debug, Clone)]
pub enum TextInputAction {
    /// Create a new subdirectory inside the current local SCP directory.
    NewLocalFolder,
    /// Rename the specified local file or directory within its parent folder.
    RenameLocal(std::path::PathBuf),
    /// Create a new subdirectory inside the current remote SCP/SFTP directory for the specified host.
    NewRemoteFolder(Uuid),
    /// Rename the specified remote file or directory in place on the specified host.
    RenameRemote(Uuid, frostssh_core::RemoteFileEntry),
    /// Change POSIX permissions (e.g. `0644`, `0755`) on the specified remote entry and host.
    ChmodRemote(Uuid, frostssh_core::RemoteFileEntry),
}

/// Mutable form state for creating or editing a [`HostProfile`].
pub struct HostEditorState {
    /// Existing host UUID when editing, or `None` when creating a new host.
    pub existing_id: Option<Uuid>,
    /// Friendly display label shown in host lists and terminal tabs.
    pub name: String,
    /// Logical group/tag name used for filtering and badge display.
    pub group: String,
    /// Target DNS hostname or IP address.
    pub hostname: String,
    /// Target SSH TCP port (`1..=65535`).
    pub port: u16,
    /// Remote SSH login username.
    pub username: String,
    /// Selected authentication strategy (vault password, vault key, or interactive prompt).
    pub auth_method: AuthMethodType,
    /// Linked vault password credential ID when `auth_method == AuthMethodType::Password`.
    pub credential_id: Option<Uuid>,
    /// Linked vault SSH key ID when `auth_method == AuthMethodType::PrivateKey`.
    pub ssh_key_id: Option<Uuid>,
    /// Remote PTY `TERM` identifier (e.g. `xterm-256color`).
    pub terminal_type: String,
    /// Preferred file transfer backend (`SCP` or `SFTP`).
    pub transfer_protocol: TransferProtocol,
    /// SSH keep-alive interval in seconds (`0` disables keep-alive probes).
    pub keep_alive_seconds: u32,
    /// Optional command automatically written to the PTY after login.
    pub startup_command: String,
    /// Free-form notes persisted with the host profile.
    pub notes: String,
    /// Original creation timestamp preserved across edits.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Most recent successful connection timestamp preserved across edits.
    pub last_connected_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl HostEditorState {
    /// Initializes editor state from an existing [`HostProfile`], or populates defaults
    /// from application settings when `existing` is `None`.
    pub fn from_existing(existing: Option<&HostProfile>, default_term: &str, default_proto: TransferProtocol, default_keep_alive: u32) -> Self {
        if let Some(h) = existing {
            Self {
                existing_id: Some(h.id),
                name: h.name.clone(),
                group: h.group.clone(),
                hostname: h.hostname.clone(),
                port: h.port,
                username: h.username.clone(),
                auth_method: h.auth_method,
                credential_id: h.credential_id,
                ssh_key_id: h.ssh_key_id,
                terminal_type: h.terminal_type.clone(),
                transfer_protocol: h.preferred_transfer_protocol,
                keep_alive_seconds: h.keep_alive_seconds,
                startup_command: h.startup_command.clone().unwrap_or_default(),
                notes: h.notes.clone(),
                created_at: h.created_at,
                last_connected_at: h.last_connected_at,
            }
        } else {
            Self {
                existing_id: None,
                name: String::new(),
                group: "Default".to_string(),
                hostname: String::new(),
                port: 22,
                username: "root".to_string(),
                auth_method: AuthMethodType::Password,
                credential_id: None,
                ssh_key_id: None,
                terminal_type: default_term.to_string(),
                transfer_protocol: default_proto,
                keep_alive_seconds: default_keep_alive,
                startup_command: String::new(),
                notes: String::new(),
                created_at: chrono::Utc::now(),
                last_connected_at: None,
            }
        }
    }
}

/// Mutable form state for creating or updating a vault [`StoredCredential`].
pub struct CredentialEditorState {
    /// Existing credential UUID when editing, or `None` when creating a new entry.
    pub existing_id: Option<Uuid>,
    /// Display name for the credential in pickers and the Secrets view.
    pub name: String,
    /// Optional default username associated with this password.
    pub username: String,
    /// Plaintext password buffer (left blank on edit to preserve the existing encrypted secret).
    pub password: String,
    /// Optional user notes stored with the credential.
    pub notes: String,
}

impl CredentialEditorState {
    /// Builds form state from an existing [`StoredCredential`] without pre-populating
    /// its decrypted secret, or returns blank inputs for a new credential.
    pub fn from_existing(existing: Option<&StoredCredential>) -> Self {
        if let Some(c) = existing {
            Self {
                existing_id: Some(c.id),
                name: c.name.clone(),
                username: c.username.clone(),
                // Intentionally blank so editing metadata does not expose or overwrite
                // the existing encrypted password unless the user enters a replacement.
                password: String::new(),
                notes: c.notes.clone(),
            }
        } else {
            Self {
                existing_id: None,
                name: String::new(),
                username: String::new(),
                password: String::new(),
                notes: String::new(),
            }
        }
    }
}

/// Mutable form state for the SSH key-pair generator dialog.
pub struct KeyGeneratorState {
    /// Vault display name and suggested filename when exporting to disk.
    pub name: String,
    /// Cryptographic algorithm (`Ed25519`, `Rsa4096`, `EcdsaP256`, etc.).
    pub algorithm: SshKeyAlgorithm,
    /// OpenSSH public-key comment suffix (defaults to `<user>@<host>`).
    pub comment: String,
    /// Optional encryption passphrase for the generated private key.
    pub passphrase: String,
    /// Whether to also persist the encrypted passphrase inside the FrostSSH DPAPI vault.
    pub save_passphrase: bool,
    /// Whether to prompt for a folder and export private + `.pub` files after generation.
    pub export_to_disk: bool,
}

impl Default for KeyGeneratorState {
    fn default() -> Self {
        let user = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "user".to_string());
        let host = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "frostssh".to_string());
        let date = chrono::Local::now().format("%Y%m%d");
        Self {
            name: format!("id_ed25519_{date}"),
            algorithm: SshKeyAlgorithm::Ed25519,
            comment: format!("{user}@{host}"),
            passphrase: String::new(),
            save_passphrase: true,
            export_to_disk: false,
        }
    }
}

/// Mutable form state for importing an existing private key into the vault.
pub struct ImportKeyState {
    /// Friendly name stored in the vault (auto-filled from filename or algorithm if blank).
    pub name: String,
    /// Raw private key text (OpenSSH, PEM, PKCS#8, or PuTTY PPK).
    pub private_key_pem: String,
    /// Passphrase used to validate/decrypt an encrypted private key during import.
    pub passphrase: String,
    /// Whether to also store the passphrase encrypted in the vault for passwordless connects.
    pub save_passphrase: bool,
}

impl Default for ImportKeyState {
    fn default() -> Self {
        Self {
            name: String::new(),
            private_key_pem: String::new(),
            passphrase: String::new(),
            save_passphrase: true,
        }
    }
}

/// Mutable form state for creating or editing an SSH [`TunnelProfile`].
pub struct TunnelEditorState {
    /// Existing tunnel UUID when editing, or `None` when creating a new tunnel.
    pub existing_id: Option<Uuid>,
    /// Friendly label displayed in the Tunnels view.
    pub name: String,
    /// Associated [`HostProfile`] UUID used as the SSH bastion/transport.
    pub host_profile_id: Uuid,
    /// Forwarding mode (`Local` `-L`, `Remote` `-R`, or `Dynamic` SOCKS5 `-D`).
    pub tunnel_type: TunnelType,
    /// Local interface address to bind (typically `127.0.0.1`).
    pub local_bind_address: String,
    /// Local TCP port number (`1..=65535`).
    pub local_port: u16,
    /// Destination host reachable from the SSH server (unused for Dynamic SOCKS5).
    pub remote_host: String,
    /// Destination TCP port (`1..=65535`, unused for Dynamic SOCKS5).
    pub remote_port: u16,
    /// Whether to start this tunnel automatically when opening a terminal to its host.
    pub auto_start_with_host: bool,
}

impl TunnelEditorState {
    /// Initializes tunnel form state from an existing [`TunnelProfile`], or populates
    /// sensible local-forwarding defaults attached to `default_host_id`.
    pub fn from_existing(existing: Option<&TunnelProfile>, default_host_id: Uuid) -> Self {
        if let Some(t) = existing {
            Self {
                existing_id: Some(t.id),
                name: t.name.clone(),
                host_profile_id: t.host_profile_id,
                tunnel_type: t.tunnel_type,
                local_bind_address: t.local_bind_address.clone(),
                local_port: t.local_port,
                remote_host: t.remote_host.clone(),
                remote_port: t.remote_port,
                auto_start_with_host: t.auto_start_with_host,
            }
        } else {
            Self {
                existing_id: None,
                name: String::new(),
                host_profile_id: default_host_id,
                tunnel_type: TunnelType::Local,
                local_bind_address: "127.0.0.1".to_string(),
                local_port: 8080,
                remote_host: "127.0.0.1".to_string(),
                remote_port: 80,
                auto_start_with_host: false,
            }
        }
    }
}

/// Mutable form state for launching a quick terminal session (either saved or ad-hoc).
pub struct QuickSessionState {
    /// Optional saved host selected from the dropdown; clearing or changing hostname falls back to ad-hoc.
    pub selected_host_id: Option<Uuid>,
    /// Target hostname or IP address.
    pub hostname: String,
    /// Target SSH TCP port.
    pub port: u16,
    /// Remote login username.
    pub username: String,
    /// `TERM` environment identifier sent to the remote PTY.
    pub terminal_type: String,
}

impl QuickSessionState {
    /// Creates an empty quick-session form prefilled with `default_term` and port `22`.
    pub fn new(default_term: &str) -> Self {
        Self {
            selected_host_id: None,
            hostname: String::new(),
            port: 22,
            username: "root".to_string(),
            terminal_type: default_term.to_string(),
        }
    }
}

/// Renders the TOFU host key verification dialog if one is pending.
///
/// Captures the user's trust/reject decision in a local variable during the
/// `egui::Window::show` closure so `pending` can be taken and its `oneshot::Sender`
/// resolved immediately afterward without overlapping borrows.
pub fn show_host_key_prompt(
    ctx: &egui::Context,
    pending: &mut Option<PendingHostKeyPrompt>,
) {
    // Defer consuming `pending` until after the closure releases its shared borrow.
    let mut decision: Option<bool> = None;
    if let Some(prompt) = pending.as_ref() {
        let title = if prompt.info.is_key_changed {
            "WARNING: SSH Host Key Changed!"
        } else {
            "Verify Unknown SSH Host Key"
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .min_width(460.0)
            .show(ctx, |ui| {
                if prompt.info.is_key_changed {
                    ui.colored_label(
                        STATUS_RED,
                        "The remote host presented a DIFFERENT host key than previously pinned! This could indicate a man-in-the-middle attack or a server reinstall.",
                    );
                } else {
                    ui.colored_label(
                        STATUS_ORANGE,
                        "This is the first time connecting to this host. Verify the fingerprint before trusting it.",
                    );
                }

                ui.add_space(8.0);
                egui::Grid::new("tofu_grid").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                    ui.strong("Host:");
                    ui.monospace(format!("{}:{}", prompt.info.hostname, prompt.info.port));
                    ui.end_row();

                    ui.strong("Algorithm:");
                    ui.monospace(&prompt.info.algorithm);
                    ui.end_row();

                    ui.strong("Fingerprint:");
                    ui.monospace(&prompt.info.fingerprint_sha256);
                    ui.end_row();

                    if let Some(ref prev) = prompt.info.previous_fingerprint_sha256 {
                        ui.strong("Previous:");
                        ui.colored_label(STATUS_RED, prev);
                        ui.end_row();
                    }
                });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button("Trust & Save Fingerprint").clicked() {
                        decision = Some(true);
                    }
                    if ui.button("Reject Connection").clicked() {
                        decision = Some(false);
                    }
                });
            });
    }

    if let Some(approved) = decision
        && let Some(prompt) = pending.take()
    {
        let _ = prompt.responder.send(approved);
    }
}

/// Renders the runtime credentials prompt (password / key passphrase) if active.
///
/// Returns `Some((host, creds, target))` on the frame the user submits the dialog
/// (via the Connect button or pressing Enter), clearing `pending` at the same time.
/// Returns `None` while the dialog remains open or if cancelled.
pub fn show_credential_prompt(
    ctx: &egui::Context,
    pending: &mut Option<PendingCredentialPrompt>,
) -> Option<(HostProfile, RuntimeCredentials, CredentialPromptTarget)> {
    // Collect submit/cancel flags inside the UI closure to avoid mutating `Option` while borrowed.
    let mut submit = false;
    let mut cancel = false;

    if let Some(prompt) = pending.as_mut() {
        egui::Window::new(format!("Authenticate — {}", prompt.host.name))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .min_width(380.0)
            .show(ctx, |ui| {
                ui.label(format!("Target: {}", prompt.host.endpoint_display()));
                ui.add_space(6.0);

                if prompt.needs_password {
                    ui.label("SSH Password:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut prompt.password_input)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                }

                if prompt.needs_key_passphrase {
                    ui.label("SSH Key Passphrase:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut prompt.passphrase_input)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Connect").clicked() {
                        submit = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
    }

    if cancel {
        *pending = None;
        return None;
    }

    if submit && let Some(prompt) = pending.take() {
        let creds = RuntimeCredentials {
            password: prompt
                .needs_password
                .then_some(prompt.password_input),
            key_passphrase: prompt
                .needs_key_passphrase
                .then_some(prompt.passphrase_input),
        };
        return Some((prompt.host, creds, prompt.target));
    }

    None
}

/// Helper to render a combo box for picking a `TERM` type while also allowing custom entry.
///
/// Populates preset options from [`TerminalTypeCatalog::COMMON_TYPES`].
pub fn term_selector_ui(ui: &mut egui::Ui, id_salt: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(value).desired_width(170.0));
        egui::ComboBox::from_id_salt(id_salt)
            .selected_text("Presets")
            .width(120.0)
            .show_ui(ui, |ui| {
                for opt in TerminalTypeCatalog::COMMON_TYPES {
                    if ui
                        .selectable_label(value == opt.term_name, opt.display_name)
                        .clicked()
                    {
                        *value = opt.term_name.to_string();
                    }
                }
            });
    });
}

/// Renders the two-column form grid for [`HostEditorState`], conditionally showing
/// the vault password or SSH key picker based on the selected [`AuthMethodType`].
pub fn render_host_editor_fields(
    ui: &mut egui::Ui,
    state: &mut HostEditorState,
    creds: &[StoredCredential],
    keys: &[StoredSshKey],
) {
    egui::Grid::new("host_editor_grid")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .show(ui, |ui| {
            ui.label("Display Name:");
            ui.add(
                egui::TextEdit::singleline(&mut state.name)
                    .hint_text("Production Web 01")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Group / Tag:");
            ui.add(
                egui::TextEdit::singleline(&mut state.group)
                    .hint_text("Default")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Hostname / IP:");
            ui.add(
                egui::TextEdit::singleline(&mut state.hostname)
                    .hint_text("10.0.0.25 or server.domain.com")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Port:");
            ui.add(egui::DragValue::new(&mut state.port).range(1..=65535));
            ui.end_row();

            ui.label("Username:");
            ui.add(
                egui::TextEdit::singleline(&mut state.username)
                    .hint_text("root")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Authentication:");
            egui::ComboBox::from_id_salt("host_auth_combo")
                .selected_text(match state.auth_method {
                    AuthMethodType::Password => "Stored Password (Vault)",
                    AuthMethodType::PrivateKey => "Stored SSH Key (Vault)",
                    AuthMethodType::Interactive => "Prompt Password on Connect",
                })
                .width(280.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut state.auth_method,
                        AuthMethodType::Password,
                        "Stored Password (Vault)",
                    );
                    ui.selectable_value(
                        &mut state.auth_method,
                        AuthMethodType::PrivateKey,
                        "Stored SSH Key (Vault)",
                    );
                    ui.selectable_value(
                        &mut state.auth_method,
                        AuthMethodType::Interactive,
                        "Prompt Password on Connect",
                    );
                });
            ui.end_row();

            if state.auth_method == AuthMethodType::Password {
                ui.label("Vault Password:");
                let selected_name = state
                    .credential_id
                    .and_then(|id| creds.iter().find(|c| c.id == id))
                    .map(|c| c.name.as_str())
                    .unwrap_or("(None — prompt on connect)");
                egui::ComboBox::from_id_salt("host_cred_combo")
                    .selected_text(selected_name)
                    .width(280.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut state.credential_id, None, "(None — prompt on connect)");
                        for c in creds {
                            ui.selectable_value(&mut state.credential_id, Some(c.id), &c.name);
                        }
                    });
                ui.end_row();
            }

            if state.auth_method == AuthMethodType::PrivateKey {
                ui.label("Vault SSH Key:");
                let selected_name = state
                    .ssh_key_id
                    .and_then(|id| keys.iter().find(|k| k.id == id))
                    .map(|k| k.name.as_str())
                    .unwrap_or("(Select SSH key)");
                egui::ComboBox::from_id_salt("host_key_combo")
                    .selected_text(selected_name)
                    .width(280.0)
                    .show_ui(ui, |ui| {
                        for k in keys {
                            ui.selectable_value(
                                &mut state.ssh_key_id,
                                Some(k.id),
                                format!("{} ({})", k.name, k.algorithm_display),
                            );
                        }
                    });
                ui.end_row();
            }

            ui.label("Terminal Type (TERM):");
            term_selector_ui(ui, "host_term_presets", &mut state.terminal_type);
            ui.end_row();

            ui.label("Preferred Transfer:");
            egui::ComboBox::from_id_salt("host_proto_combo")
                .selected_text(state.transfer_protocol.label())
                .width(140.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.transfer_protocol, TransferProtocol::Scp, "SCP");
                    ui.selectable_value(&mut state.transfer_protocol, TransferProtocol::Sftp, "SFTP");
                });
            ui.end_row();

            ui.label("Keep-Alive (sec):");
            ui.add(egui::DragValue::new(&mut state.keep_alive_seconds).range(0..=600));
            ui.end_row();

            ui.label("Startup Command:");
            ui.add(
                egui::TextEdit::singleline(&mut state.startup_command)
                    .hint_text("e.g. tmux attach || tmux")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Notes:");
            ui.add(
                egui::TextEdit::multiline(&mut state.notes)
                    .desired_rows(2)
                    .desired_width(280.0),
            );
            ui.end_row();
        });
}
