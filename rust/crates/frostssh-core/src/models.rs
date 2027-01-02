//! Serializable domain models and UI catalogs for the FrostSSH vault and session configuration.
//!
//! # C# WinUI 3 Vault Compatibility
//!
//! Every persisted struct and enum in this module uses `#[serde(rename_all = "PascalCase")]`
//! (with targeted field renames such as `TunnelProfile::tunnel_type` -> `"Type"`) and per-field
//! `#[serde(default = "...")]` fallbacks. This guarantees bidirectional JSON compatibility with
//! `%LocalAppData%\FrostSSH\vault.json` files produced by the original C# WinUI 3 FrostSSH client,
//! even when older vault files omit newly added optional settings.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported SSH authentication methods for a saved host profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AuthMethodType {
    /// Authenticate with a password (resolved from a stored credential or prompted at connect time).
    #[default]
    Password,
    /// Authenticate with an asymmetric SSH private key stored in the vault.
    PrivateKey,
    /// Always prompt interactively for credentials at connect time (tries password + keyboard-interactive).
    Interactive,
}

/// Supported asymmetric key algorithms for generating OpenSSH key pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum SshKeyAlgorithm {
    /// Edwards-curve Digital Signature Algorithm over Curve25519 (recommended default).
    #[default]
    Ed25519,
    /// RSA with a 2048-bit modulus.
    Rsa2048,
    /// RSA with a 3072-bit modulus.
    Rsa3072,
    /// RSA with a 4096-bit modulus.
    Rsa4096,
    /// ECDSA over NIST P-256 (`ecdsa-sha2-nistp256`).
    EcdsaP256,
    /// ECDSA over NIST P-384 (`ecdsa-sha2-nistp384`).
    EcdsaP384,
    /// ECDSA over NIST P-521 (`ecdsa-sha2-nistp521`).
    EcdsaP521,
}

impl SshKeyAlgorithm {
    /// Ordered list of all supported key generation algorithms for UI pickers.
    pub const ALL: &'static [SshKeyAlgorithm] = &[
        SshKeyAlgorithm::Ed25519,
        SshKeyAlgorithm::Rsa2048,
        SshKeyAlgorithm::Rsa3072,
        SshKeyAlgorithm::Rsa4096,
        SshKeyAlgorithm::EcdsaP256,
        SshKeyAlgorithm::EcdsaP384,
        SshKeyAlgorithm::EcdsaP521,
    ];

    /// Returns a descriptive UI label for algorithm selection dropdowns.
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

    /// Returns a concise algorithm name persisted in [`StoredSshKey::algorithm_display`].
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
    /// Local port forward (`ssh -L`): listens locally and forwards over SSH to a remote host/port.
    #[default]
    Local,
    /// Remote port forward (`ssh -R`): listens on the SSH server and forwards back to a local target.
    Remote,
    /// Dynamic SOCKS5 proxy (`ssh -D`): listens locally and routes arbitrary TCP targets via `direct-tcpip`.
    Dynamic,
}

impl TunnelType {
    /// Returns a compact label including the equivalent OpenSSH CLI flag (`-L`, `-R`, `-D`).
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
    /// Pure-Rust SCP sink/source protocol (`scp -t` / `scp -f`) over an SSH exec channel.
    #[default]
    Scp,
    /// Native SFTP v3 subsystem (`russh-sftp`); falls back to SCP if the server disables SFTP.
    Sftp,
}

impl TransferProtocol {
    /// Returns the uppercase protocol name (`"SCP"` or `"SFTP"`) for UI badges.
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
    /// Solid or hollow character cell block cursor.
    #[default]
    Block,
    /// Thin vertical I-beam cursor at the leading edge of the cell.
    Bar,
    /// Horizontal underline cursor along the bottom of the cell.
    Underline,
}

impl TerminalCursorStyle {
    /// All supported cursor styles in UI display order.
    pub const ALL: &'static [TerminalCursorStyle] = &[
        TerminalCursorStyle::Block,
        TerminalCursorStyle::Bar,
        TerminalCursorStyle::Underline,
    ];

    /// Returns the human-readable cursor style name for settings pickers.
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
    /// Detailed single-column list showing full endpoint and metadata.
    #[default]
    List,
    /// Condensed multi-row view optimized for large host inventories.
    Compact,
    /// Card grid layout grouped visually by host category.
    Tiles,
}

/// Metadata describing a standard `TERM` environment identifier offered in host/app settings.
#[derive(Debug, Clone, Copy)]
pub struct TerminalTypeOption {
    /// Exact `TERM` value sent in the SSH `pty-req` message (e.g., `"xterm-256color"`).
    pub term_name: &'static str,
    /// Label displayed in dropdown menus.
    pub display_name: &'static str,
    /// Short explanation of capabilities and compatibility.
    pub description: &'static str,
}

/// Built-in catalogs of common terminal types, color themes, and monospace fonts.
pub struct TerminalTypeCatalog;

impl TerminalTypeCatalog {
    /// Curated list of standard `TERM` values from modern 256-color xterm to legacy VT100/dumb.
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

    /// Built-in terminal color palette names supported by the FrostSSH UI.
    pub const TERMINAL_THEMES: &'static [&'static str] = &[
        "Frost Dark",
        "One Dark",
        "Dracula",
        "Solarized Dark",
        "Catppuccin Mocha",
        "Frost Light",
    ];

    /// Recommended monospace font families available on Windows and developer workstations.
    pub const MONOSPACE_FONTS: &'static [&'static str] = &[
        "Cascadia Mono",
        "Cascadia Code",
        "Consolas",
        "JetBrains Mono",
        "Fira Code",
        "Courier New",
    ];
}

// Serde default-value helpers kept in sync with the C# WinUI 3 vault schema defaults.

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

fn default_resource_monitor_font_size() -> u16 {
    13
}

fn default_scrollback() -> usize {
    5000
}

fn default_app_theme() -> String {
    "System".to_string()
}

fn default_transfer_rekey_limit_gb() -> u32 {
    4
}

fn default_schema_version() -> i32 {
    1
}

/// Saved SSH server connection profile persisted inside the FrostSSH vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HostProfile {
    /// Unique identifier for this host profile (referenced by [`TunnelProfile::host_profile_id`]).
    pub id: Uuid,
    /// Human-friendly display label shown in the hosts list and terminal tabs.
    pub name: String,
    /// Logical folder/category used to organize and sort hosts (defaults to `"Default"`).
    #[serde(default = "default_group")]
    pub group: String,
    /// DNS name or IP address of the SSH server.
    pub hostname: String,
    /// TCP port of the SSH server (defaults to `22`).
    #[serde(default = "default_port")]
    pub port: u16,
    /// SSH login username (defaults to `"root"`).
    #[serde(default = "default_username")]
    pub username: String,
    /// Primary authentication strategy used when connecting to this host.
    pub auth_method: AuthMethodType,
    /// Optional reference to a [`StoredCredential`] used when `auth_method` is [`AuthMethodType::Password`].
    pub credential_id: Option<Uuid>,
    /// Optional reference to a [`StoredSshKey`] used when `auth_method` is [`AuthMethodType::PrivateKey`].
    pub ssh_key_id: Option<Uuid>,
    /// `TERM` identifier requested during PTY allocation (falls back to app default if blank).
    #[serde(default = "default_term")]
    pub terminal_type: String,
    /// Interval in seconds between SSH keepalive probes (`0` disables keepalives).
    #[serde(default = "default_keep_alive")]
    pub keep_alive_seconds: u32,
    /// Default file-transfer engine selected when opening this host in the file manager.
    pub preferred_transfer_protocol: TransferProtocol,
    /// Optional command automatically written to the remote shell immediately after connecting.
    pub startup_command: Option<String>,
    /// Free-form user notes associated with this server.
    pub notes: String,
    /// UTC timestamp when the host profile was first created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp of the most recent successful terminal connection, if any.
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
    /// Returns a formatted `user@host:port` endpoint string for UI display and logging.
    pub fn endpoint_display(&self) -> String {
        format!("{}@{}:{}", self.username, self.hostname, self.port)
    }
}

/// Reusable password credential entry whose password is encrypted with Windows DPAPI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct StoredCredential {
    /// Unique identifier referenced by [`HostProfile::credential_id`].
    pub id: Uuid,
    /// User-facing label for this credential entry.
    pub name: String,
    /// Fallback username used if a linked host leaves its own username blank.
    pub username: String,
    /// Base64-encoded DPAPI ciphertext of the password (never stored in plaintext).
    pub encrypted_password: String,
    /// Free-form user notes.
    pub notes: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp of the most recent update.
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
    /// Unique identifier referenced by [`HostProfile::ssh_key_id`].
    pub id: Uuid,
    /// User-facing label for this SSH key.
    pub name: String,
    /// Display string describing the key algorithm (e.g., `"Ed25519"`, `"RSA 4096"`).
    pub algorithm_display: String,
    /// Single-line OpenSSH `authorized_keys`-formatted public key.
    pub public_key_open_ssh: String,
    /// Standard OpenSSH unpadded Base64 SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint_sha256: String,
    /// Comment embedded in the public key (e.g., `user@host`).
    pub comment: String,
    /// Base64-encoded DPAPI ciphertext of the private key PEM/OpenSSH blob.
    pub encrypted_private_key: String,
    /// Optional Base64-encoded DPAPI ciphertext of the key passphrase, if saved in the vault.
    pub encrypted_passphrase: Option<String>,
    /// Indicates whether the private key itself is passphrase-encrypted (even if not saved in vault).
    pub has_passphrase: bool,
    /// UTC creation/import timestamp.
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
    /// Unique identifier for this tunnel profile.
    pub id: Uuid,
    /// User-facing display name for the tunnel.
    pub name: String,
    /// Identifier of the [`HostProfile`] through which this tunnel connects.
    pub host_profile_id: Uuid,
    /// Forwarding direction (`Local`, `Remote`, or `Dynamic`).
    /// Serialized as `"Type"` to match the C# `TunnelProfile.Type` property.
    #[serde(rename = "Type")]
    pub tunnel_type: TunnelType,
    /// Local listen interface (for Local/Dynamic) or local destination host (for Remote).
    #[serde(default = "default_local_bind")]
    pub local_bind_address: String,
    /// Local listen port (for Local/Dynamic) or local destination port (for Remote).
    #[serde(default = "default_local_port")]
    pub local_port: u16,
    /// Remote target host (for Local) or remote bind interface (for Remote; `"*"` maps to `"0.0.0.0"`).
    #[serde(default = "default_local_bind")]
    pub remote_host: String,
    /// Remote target port (for Local) or remote bind port (for Remote).
    #[serde(default = "default_remote_port")]
    pub remote_port: u16,
    /// When `true`, interactive terminal sessions for `host_profile_id` automatically activate this tunnel.
    pub auto_start_with_host: bool,
    /// Free-form user notes.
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
    /// Returns a compact route summary string displayed in the Tunnels list and status logs.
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
    /// Normalized `<lowercase_hostname>:<port>` lookup key.
    pub host_key: String,
    /// OpenSSH public key algorithm identifier (e.g., `"ssh-ed25519"`).
    pub algorithm: String,
    /// Unpadded Base64 SHA-256 host key fingerprint (`SHA256:...`).
    pub fingerprint_sha256: String,
    /// UTC timestamp when the host key was first trusted.
    pub first_seen_at: DateTime<Utc>,
    /// UTC timestamp when the host key was most recently trusted or updated.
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
    /// Fallback `TERM` value used when a host profile leaves `terminal_type` empty.
    #[serde(default = "default_term")]
    pub default_terminal_type: String,
    /// Name of the active terminal color palette (from [`TerminalTypeCatalog::TERMINAL_THEMES`]).
    #[serde(default = "default_terminal_theme")]
    pub terminal_theme: String,
    /// Monospace font family used in the terminal emulator.
    #[serde(default = "default_font_family")]
    pub font_family: String,
    /// Terminal font size in logical points.
    #[serde(default = "default_font_size")]
    pub font_size: u16,
    /// Visual cursor shape rendered in the terminal emulator.
    pub cursor_style: TerminalCursorStyle,
    /// Whether the terminal cursor blinks.
    #[serde(default = "default_true")]
    pub cursor_blink: bool,
    /// Maximum number of scrollback history lines retained per terminal tab.
    #[serde(default = "default_scrollback")]
    pub scrollback_lines: usize,
    /// Default file-transfer protocol for newly created hosts and ad-hoc file manager sessions.
    pub default_transfer_protocol: TransferProtocol,
    /// Optional user-chosen starting local directory for the dual-pane SCP/SFTP file browser.
    pub default_local_scp_directory: Option<String>,
    /// Default SSH keepalive interval in seconds for newly created hosts.
    #[serde(default = "default_keep_alive")]
    pub default_keep_alive_seconds: u32,
    /// When `true`, unknown SSH host keys require interactive approval; when `false`, first-seen keys are auto-trusted (changed keys still warn).
    #[serde(default = "default_true")]
    pub strict_host_key_checking: bool,
    /// Overall application chrome theme (`"System"`, `"Dark"`, or `"Light"`).
    #[serde(default = "default_app_theme")]
    pub app_theme: String,
    /// Preferred gallery layout for the Hosts page.
    pub hosts_view_mode: HostsViewMode,
    /// Client-side SSH key re-exchange byte threshold in GiB for SCP/SFTP file-transfer sessions (`1..=16`, default `4`).
    #[serde(default = "default_transfer_rekey_limit_gb")]
    pub transfer_rekey_limit_gb: u32,
    /// When `true`, SCP/SFTP sessions prefer hardware-accelerated AES ciphers (`aes256-gcm`, `aes256-ctr`)
    /// ahead of `chacha20-poly1305` for higher bulk throughput and OpenSSH's 4 GiB default server rekey limit.
    #[serde(default = "default_true")]
    pub prefer_aes_for_transfers: bool,
    /// When `true`, displays a MobaXterm-style bottom status bar in the active SSH terminal reporting
    /// live remote CPU, memory, and swap usage (for Linux `/proc`-capable hosts).
    #[serde(default = "default_true")]
    pub show_terminal_resource_monitor: bool,
    /// Font size in logical pixels for the terminal resource monitor status bar (`10..=20`, default `13`).
    #[serde(default = "default_resource_monitor_font_size")]
    pub resource_monitor_font_size: u16,
    /// When `true`, enables 24-bit RGB Truecolor rendering in the terminal and advertises
    /// `COLORTERM=truecolor` to remote SSH sessions; when `false`, RGB colors are quantized to
    /// the standard 256-color xterm palette.
    #[serde(default = "default_true")]
    pub enable_truecolor: bool,
}

impl AppSettings {
    /// Curated SSH rekey threshold presets (in GiB) offered in the Settings UI for file transfers.
    pub const TRANSFER_REKEY_LIMIT_OPTIONS_GB: &'static [u32] = &[1, 2, 4, 8, 16];
    /// Minimum supported font size (in logical pixels) for the terminal resource monitor status bar.
    pub const MIN_RESOURCE_MONITOR_FONT_SIZE: u16 = 10;
    /// Maximum supported font size (in logical pixels) for the terminal resource monitor status bar.
    pub const MAX_RESOURCE_MONITOR_FONT_SIZE: u16 = 20;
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
            transfer_rekey_limit_gb: default_transfer_rekey_limit_gb(),
            prefer_aes_for_transfers: true,
            show_terminal_resource_monitor: true,
            resource_monitor_font_size: default_resource_monitor_font_size(),
            enable_truecolor: true,
        }
    }
}

/// Root JSON document serialized to `vault.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct VaultData {
    /// Vault schema version number (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: i32,
    /// Saved SSH host connection profiles.
    pub hosts: Vec<HostProfile>,
    /// DPAPI-encrypted reusable password credentials.
    pub credentials: Vec<StoredCredential>,
    /// DPAPI-encrypted SSH key pairs.
    pub ssh_keys: Vec<StoredSshKey>,
    /// Saved SSH port-forwarding tunnel definitions.
    pub tunnels: Vec<TunnelProfile>,
    /// Pinned SSH server host keys for TOFU verification.
    pub known_hosts: Vec<KnownHostEntry>,
    /// Global application settings and defaults.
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
