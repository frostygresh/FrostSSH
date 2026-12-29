use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported SSH authentication methods for a saved host profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AuthMethodType {
    #[default]
    Password,
    PrivateKey,
    Interactive,
}

/// Supported asymmetric key algorithms for generating OpenSSH key pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum SshKeyAlgorithm {
    #[default]
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
}

impl SshKeyAlgorithm {
    pub const ALL: &'static [SshKeyAlgorithm] = &[
        SshKeyAlgorithm::Ed25519,
        SshKeyAlgorithm::Rsa2048,
        SshKeyAlgorithm::Rsa3072,
        SshKeyAlgorithm::Rsa4096,
        SshKeyAlgorithm::EcdsaP256,
        SshKeyAlgorithm::EcdsaP384,
        SshKeyAlgorithm::EcdsaP521,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SshKeyAlgorithm::Ed25519 => "Ed25519 (Recommended)",
            SshKeyAlgorithm::Rsa2048 => "RSA 2048-bit",
            SshKeyAlgorithm::Rsa3072 => "RSA 3072-bit",
            SshKeyAlgorithm::Rsa4096 => "RSA 4096-bit",
            SshKeyAlgorithm::EcdsaP256 => "ECDSA NIST P-256",
            SshKeyAlgorithm::EcdsaP384 => "ECDSA NIST P-384",
            SshKeyAlgorithm::EcdsaP521 => "ECDSA NIST P-521",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            SshKeyAlgorithm::Ed25519 => "Ed25519",
            SshKeyAlgorithm::Rsa2048 => "RSA 2048",
            SshKeyAlgorithm::Rsa3072 => "RSA 3072",
            SshKeyAlgorithm::Rsa4096 => "RSA 4096",
            SshKeyAlgorithm::EcdsaP256 => "ECDSA P-256",
            SshKeyAlgorithm::EcdsaP384 => "ECDSA P-384",
            SshKeyAlgorithm::EcdsaP521 => "ECDSA P-521",
        }
    }
}

/// SSH port-forwarding tunnel direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum TunnelType {
    #[default]
    Local,
    Remote,
    Dynamic,
}

impl TunnelType {
    pub fn short_label(self) -> &'static str {
        match self {
            TunnelType::Local => "Local (-L)",
            TunnelType::Remote => "Remote (-R)",
            TunnelType::Dynamic => "SOCKS5 (-D)",
        }
    }
}

/// File transfer engine used by the dual-pane file manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum TransferProtocol {
    #[default]
    Scp,
    Sftp,
}

impl TransferProtocol {
    pub fn label(self) -> &'static str {
        match self {
            TransferProtocol::Scp => "SCP",
            TransferProtocol::Sftp => "SFTP",
        }
    }
}

/// Visual cursor shape rendered inside the terminal emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum TerminalCursorStyle {
    #[default]
    Block,
    Bar,
    Underline,
}

impl TerminalCursorStyle {
    pub const ALL: &'static [TerminalCursorStyle] = &[
        TerminalCursorStyle::Block,
        TerminalCursorStyle::Bar,
        TerminalCursorStyle::Underline,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TerminalCursorStyle::Block => "Block",
            TerminalCursorStyle::Bar => "Bar",
            TerminalCursorStyle::Underline => "Underline",
        }
    }
}

/// Display layout mode for the saved hosts gallery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum HostsViewMode {
    #[default]
    List,
    Compact,
    Tiles,
}

/// Metadata describing a standard `TERM` environment identifier.
#[derive(Debug, Clone, Copy)]
pub struct TerminalTypeOption {
    pub term_name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
}

/// Built-in catalogs of common terminal types, color themes, and monospace fonts.
pub struct TerminalTypeCatalog;

impl TerminalTypeCatalog {
    pub const COMMON_TYPES: &'static [TerminalTypeOption] = &[
        TerminalTypeOption {
            term_name: "xterm-256color",
            display_name: "xterm-256color (Recommended)",
            description: "Modern XTerm with 256-color & truecolor support",
        },
        TerminalTypeOption {
            term_name: "xterm",
            display_name: "xterm",
            description: "Classic XTerm emulation (16 colors)",
        },
        TerminalTypeOption {
            term_name: "vt100",
            display_name: "vt100",
            description: "DEC VT100 standard — widely supported on legacy & network devices",
        },
        TerminalTypeOption {
            term_name: "vt220",
            display_name: "vt220",
            description: "DEC VT220 — extended function keys & character sets",
        },
        TerminalTypeOption {
            term_name: "ansi",
            display_name: "ansi",
            description: "Standard ANSI terminal escape sequences",
        },
        TerminalTypeOption {
            term_name: "screen-256color",
            display_name: "screen-256color",
            description: "GNU Screen compatible 256-color terminal",
        },
        TerminalTypeOption {
            term_name: "tmux-256color",
            display_name: "tmux-256color",
            description: "tmux multiplexer compatible 256-color terminal",
        },
        TerminalTypeOption {
            term_name: "linux",
            display_name: "linux",
            description: "Linux virtual console emulation",
        },
        TerminalTypeOption {
            term_name: "dumb",
            display_name: "dumb",
            description: "Minimal plain-text terminal without escape sequence capabilities",
        },
    ];

    pub const TERMINAL_THEMES: &'static [&'static str] = &[
        "Frost Dark",
        "One Dark",
        "Dracula",
        "Solarized Dark",
        "Catppuccin Mocha",
        "Frost Light",
    ];

    pub const MONOSPACE_FONTS: &'static [&'static str] = &[
        "Cascadia Mono",
        "Cascadia Code",
        "Consolas",
        "JetBrains Mono",
        "Fira Code",
        "Courier New",
    ];
}

fn default_group() -> String {
    "Default".to_string()
}

fn default_port() -> u16 {
    22
}

fn default_username() -> String {
    "root".to_string()
}

fn default_term() -> String {
    "xterm-256color".to_string()
}

fn default_keep_alive() -> u32 {
    30
}

fn default_true() -> bool {
    true
}

fn default_local_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_local_port() -> u16 {
    8080
}

fn default_remote_port() -> u16 {
    80
}

fn default_terminal_theme() -> String {
    "Frost Dark".to_string()
}

fn default_font_family() -> String {
    "Cascadia Mono".to_string()
}

fn default_font_size() -> u16 {
    14
}

fn default_scrollback() -> usize {
    5000
}

fn default_app_theme() -> String {
    "System".to_string()
}

fn default_schema_version() -> i32 {
    1
}

/// Saved SSH server connection profile persisted inside the FrostSSH vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HostProfile {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_group")]
    pub group: String,
    pub hostname: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_username")]
    pub username: String,
    pub auth_method: AuthMethodType,
    pub credential_id: Option<Uuid>,
    pub ssh_key_id: Option<Uuid>,
    #[serde(default = "default_term")]
    pub terminal_type: String,
    #[serde(default = "default_keep_alive")]
    pub keep_alive_seconds: u32,
    pub preferred_transfer_protocol: TransferProtocol,
    pub startup_command: Option<String>,
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub last_connected_at: Option<DateTime<Utc>>,
}

impl Default for HostProfile {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            group: default_group(),
            hostname: String::new(),
            port: default_port(),
            username: default_username(),
            auth_method: AuthMethodType::Password,
            credential_id: None,
            ssh_key_id: None,
            terminal_type: default_term(),
            keep_alive_seconds: default_keep_alive(),
            preferred_transfer_protocol: TransferProtocol::Scp,
            startup_command: None,
            notes: String::new(),
            created_at: Utc::now(),
            last_connected_at: None,
        }
    }
}

impl HostProfile {
    /// Formatted `user@host:port` string for UI display.
    pub fn endpoint_display(&self) -> String {
        format!("{}@{}:{}", self.username, self.hostname, self.port)
    }
}

/// Reusable password credential entry whose password is encrypted with Windows DPAPI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct StoredCredential {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    pub encrypted_password: String,
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Default for StoredCredential {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            username: String::new(),
            encrypted_password: String::new(),
            notes: String::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

/// Stored SSH key pair whose private key (and optional passphrase) are encrypted with Windows DPAPI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct StoredSshKey {
    pub id: Uuid,
    pub name: String,
    pub algorithm_display: String,
    pub public_key_open_ssh: String,
    pub fingerprint_sha256: String,
    pub comment: String,
    pub encrypted_private_key: String,
    pub encrypted_passphrase: Option<String>,
    pub has_passphrase: bool,
    pub created_at: DateTime<Utc>,
}

impl Default for StoredSshKey {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            algorithm_display: "Ed25519".to_string(),
            public_key_open_ssh: String::new(),
            fingerprint_sha256: String::new(),
            comment: String::new(),
            encrypted_private_key: String::new(),
            encrypted_passphrase: None,
            has_passphrase: false,
            created_at: Utc::now(),
        }
    }
}

/// Saved SSH port-forwarding tunnel definition linked to a [`HostProfile`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TunnelProfile {
    pub id: Uuid,
    pub name: String,
    pub host_profile_id: Uuid,
    #[serde(rename = "Type")]
    pub tunnel_type: TunnelType,
    #[serde(default = "default_local_bind")]
    pub local_bind_address: String,
    #[serde(default = "default_local_port")]
    pub local_port: u16,
    #[serde(default = "default_local_bind")]
    pub remote_host: String,
    #[serde(default = "default_remote_port")]
    pub remote_port: u16,
    pub auto_start_with_host: bool,
    pub notes: String,
}

impl Default for TunnelProfile {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            host_profile_id: Uuid::nil(),
            tunnel_type: TunnelType::Local,
            local_bind_address: default_local_bind(),
            local_port: default_local_port(),
            remote_host: default_local_bind(),
            remote_port: default_remote_port(),
            auto_start_with_host: false,
            notes: String::new(),
        }
    }
}

impl TunnelProfile {
    /// Compact route description displayed in the Tunnels list and status logs.
    pub fn route_summary(&self) -> String {
        match self.tunnel_type {
            TunnelType::Local => format!(
                "L  {}:{} \u{2192} {}:{}",
                self.local_bind_address, self.local_port, self.remote_host, self.remote_port
            ),
            TunnelType::Remote => format!(
                "R  {}:{} \u{2192} {}:{}",
                self.remote_host, self.remote_port, self.local_bind_address, self.local_port
            ),
            TunnelType::Dynamic => {
                format!("D  SOCKS5 {}:{}", self.local_bind_address, self.local_port)
            }
        }
    }
}

/// Pinned SSH server host key fingerprint used for Trust-On-First-Use (TOFU) verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct KnownHostEntry {
    pub host_key: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

impl Default for KnownHostEntry {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            host_key: String::new(),
            algorithm: String::new(),
            fingerprint_sha256: String::new(),
            first_seen_at: now,
            last_seen_at: now,
        }
    }
}

/// User-configurable terminal, transfer, security, and UI preferences.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AppSettings {
    #[serde(default = "default_term")]
    pub default_terminal_type: String,
    #[serde(default = "default_terminal_theme")]
    pub terminal_theme: String,
    #[serde(default = "default_font_family")]
    pub font_family: String,
    #[serde(default = "default_font_size")]
    pub font_size: u16,
    pub cursor_style: TerminalCursorStyle,
    #[serde(default = "default_true")]
    pub cursor_blink: bool,
    #[serde(default = "default_scrollback")]
    pub scrollback_lines: usize,
    pub default_transfer_protocol: TransferProtocol,
    pub default_local_scp_directory: Option<String>,
    #[serde(default = "default_keep_alive")]
    pub default_keep_alive_seconds: u32,
    #[serde(default = "default_true")]
    pub strict_host_key_checking: bool,
    #[serde(default = "default_app_theme")]
    pub app_theme: String,
    pub hosts_view_mode: HostsViewMode,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            default_terminal_type: default_term(),
            terminal_theme: default_terminal_theme(),
            font_family: default_font_family(),
            font_size: default_font_size(),
            cursor_style: TerminalCursorStyle::Block,
            cursor_blink: true,
            scrollback_lines: default_scrollback(),
            default_transfer_protocol: TransferProtocol::Scp,
            default_local_scp_directory: None,
            default_keep_alive_seconds: default_keep_alive(),
            strict_host_key_checking: true,
            app_theme: default_app_theme(),
            hosts_view_mode: HostsViewMode::List,
        }
    }
}

/// Root JSON document serialized to `vault.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct VaultData {
    #[serde(default = "default_schema_version")]
    pub schema_version: i32,
    pub hosts: Vec<HostProfile>,
    pub credentials: Vec<StoredCredential>,
    pub ssh_keys: Vec<StoredSshKey>,
    pub tunnels: Vec<TunnelProfile>,
    pub known_hosts: Vec<KnownHostEntry>,
    pub settings: AppSettings,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            schema_version: 1,
            hosts: Vec::new(),
            credentials: Vec::new(),
            ssh_keys: Vec::new(),
            tunnels: Vec::new(),
            known_hosts: Vec::new(),
            settings: AppSettings::default(),
        }
    }
}
