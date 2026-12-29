use frostssh_core::{
    AuthMethodType, HostKeyPromptInfo, HostProfile, RuntimeCredentials, SshKeyAlgorithm,
    StoredCredential, StoredSshKey, TerminalTypeCatalog, TransferProtocol, TunnelProfile,
    TunnelType,
};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::theme::{STATUS_ORANGE, STATUS_RED};

/// Pending TOFU host key approval request awaiting user confirmation in the UI.
pub struct PendingHostKeyPrompt {
    pub info: HostKeyPromptInfo,
    pub responder: oneshot::Sender<bool>,
}

/// Pending runtime credential prompt (password and/or SSH key passphrase).
pub struct PendingCredentialPrompt {
    pub host: HostProfile,
    pub needs_password: bool,
    pub needs_key_passphrase: bool,
    pub password_input: String,
    pub passphrase_input: String,
    pub target: CredentialPromptTarget,
}

#[derive(Debug, Clone)]
pub enum CredentialPromptTarget {
    OpenTerminal,
    ConnectScp,
    StartTunnel(TunnelProfile),
}

/// Active modal dialog state rendered above the main workspace.
pub enum ActiveModal {
    Message {
        title: String,
        body: String,
    },
    Confirm {
        title: String,
        body: String,
        confirm_label: String,
        action: ConfirmAction,
    },
    TextInput {
        title: String,
        label: String,
        value: String,
        action: TextInputAction,
    },
    HostEditor(HostEditorState),
    CredentialEditor(CredentialEditorState),
    KeyGenerator(KeyGeneratorState),
    ImportKey(ImportKeyState),
    TunnelEditor(TunnelEditorState),
    QuickSession(QuickSessionState),
}

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    DeleteHost(Uuid),
    DeleteCredential(Uuid),
    DeleteSshKey(Uuid),
    DeleteTunnel(Uuid),
    ClearKnownHosts,
    DeleteLocalPaths(Vec<std::path::PathBuf>),
    DeleteRemoteEntries(Vec<frostssh_core::RemoteFileEntry>),
}

#[derive(Debug, Clone)]
pub enum TextInputAction {
    NewLocalFolder,
    RenameLocal(std::path::PathBuf),
    NewRemoteFolder,
    RenameRemote(frostssh_core::RemoteFileEntry),
    ChmodRemote(frostssh_core::RemoteFileEntry),
}

pub struct HostEditorState {
    pub existing_id: Option<Uuid>,
    pub name: String,
    pub group: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth_method: AuthMethodType,
    pub credential_id: Option<Uuid>,
    pub ssh_key_id: Option<Uuid>,
    pub terminal_type: String,
    pub transfer_protocol: TransferProtocol,
    pub keep_alive_seconds: u32,
    pub startup_command: String,
    pub notes: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_connected_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl HostEditorState {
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

pub struct CredentialEditorState {
    pub existing_id: Option<Uuid>,
    pub name: String,
    pub username: String,
    pub password: String,
    pub notes: String,
}

impl CredentialEditorState {
    pub fn from_existing(existing: Option<&StoredCredential>) -> Self {
        if let Some(c) = existing {
            Self {
                existing_id: Some(c.id),
                name: c.name.clone(),
                username: c.username.clone(),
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

pub struct KeyGeneratorState {
    pub name: String,
    pub algorithm: SshKeyAlgorithm,
    pub comment: String,
    pub passphrase: String,
    pub save_passphrase: bool,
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

pub struct ImportKeyState {
    pub name: String,
    pub private_key_pem: String,
    pub passphrase: String,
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

pub struct TunnelEditorState {
    pub existing_id: Option<Uuid>,
    pub name: String,
    pub host_profile_id: Uuid,
    pub tunnel_type: TunnelType,
    pub local_bind_address: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub auto_start_with_host: bool,
}

impl TunnelEditorState {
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

pub struct QuickSessionState {
    pub selected_host_id: Option<Uuid>,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub terminal_type: String,
}

impl QuickSessionState {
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
pub fn show_host_key_prompt(
    ctx: &egui::Context,
    pending: &mut Option<PendingHostKeyPrompt>,
) {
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
pub fn show_credential_prompt(
    ctx: &egui::Context,
    pending: &mut Option<PendingCredentialPrompt>,
) -> Option<(HostProfile, RuntimeCredentials, CredentialPromptTarget)> {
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
