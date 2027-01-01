//! Core headless SSH, vault, key management, port-forwarding, and file-transfer library for FrostSSH.
//!
//! This crate encapsulates all business logic and protocol handling independently of any GUI
//! toolkit so it can be driven by the desktop frontend or exercised directly in integration tests.
//!
//! # Architecture & Modules
//!
//! - [`models`]: Domain models serialized using PascalCase JSON to maintain drop-in vault
//!   compatibility with the legacy C# WinUI 3 FrostSSH client.
//! - [`security`]: Secret encryption at rest via Windows DPAPI (`CryptProtectData` /
//!   `CryptUnprotectData`) using the exact shared entropy string from the C# vault.
//! - [`vault`]: Thread-safe CRUD persistence for hosts, encrypted credentials, SSH keys,
//!   tunnels, TOFU known hosts, and user settings with atomic `.tmp` + rename writes.
//! - [`keygen`]: OpenSSH v1 key-pair generation (Ed25519, RSA, ECDSA) with optional
//!   bcrypt + AES-256-CTR passphrase protection and multi-format private key validation.
//! - [`ssh_client`]: `russh` session establishment, TOFU host-key verification, authentication
//!   (public key, password, keyboard-interactive fallback), and remote-forward dispatch.
//! - [`terminal`]: Interactive SSH PTY shell lifecycle, resize forwarding, startup commands,
//!   and host-scoped auto-start tunnel orchestration.
//! - [`tunnel`]: Local (`-L`), remote (`-R`), and dynamic RFC 1928 SOCKS5 (`-D`) port forwarding.
//! - [`scp_sftp`]: Dual-engine SFTP and pure-Rust SCP sink/source (`scp -t` / `scp -f`) transfers
//!   with cooperative cancellation, background channel draining, and stall recovery.
//! - [`resource_monitor`]: Lightweight `/proc` CPU, memory, swap, and load-average telemetry
//!   streamed over a multiplexed SSH `exec` channel for the active terminal session.
//! - [`ls_parser`]: POSIX `ls -la` output parsing, remote path helpers, and local directory resolution.

/// OpenSSH key generation, passphrase encryption, and private key validation.
pub mod keygen;
/// POSIX `ls -la` parsing, remote path utilities, and file size formatting.
pub mod ls_parser;
/// Serializable domain models matching the C# WinUI 3 PascalCase `vault.json` schema.
pub mod models;
/// Lightweight remote Linux CPU, memory, and swap telemetry sampler and parser.
pub mod resource_monitor;
/// Dual-engine SFTP and pure-Rust SCP file transfer and remote directory management.
pub mod scp_sftp;
/// Secret protection abstraction and Windows DPAPI implementation.
pub mod security;
/// `russh` connection factory, TOFU host-key verification, and authentication flows.
pub mod ssh_client;
/// Interactive SSH PTY session loop and event/command channels.
pub mod terminal;
/// Local, remote, and SOCKS5 dynamic SSH port-forwarding services.
pub mod tunnel;
/// Thread-safe, atomic JSON vault persistence layer.
pub mod vault;

pub use keygen::{GeneratedSshKeyPair, ImportedSshKeyInfo, SshKeyGeneratorService};
pub use ls_parser::{
    RemoteFileEntry, TransferProgress, combine_remote_path, escape_posix_arg, format_file_size,
    get_parent_remote_path, parse_remote_ls, resolve_default_local_directory,
};
pub use models::*;
pub use resource_monitor::{
    REMOTE_RESOURCE_POLL_SCRIPT, RemoteResourceSnapshot, ResourceMonitorStatus,
    ResourceParseOutput, ResourceStreamParser,
};
pub use scp_sftp::{ScpTransferService, TransferCancelToken};
pub use security::{DataProtector, WindowsDpapiProtector};
pub use ssh_client::{
    BULK_TRANSFER_CHANNEL_BUFFER_SIZE, BULK_TRANSFER_CIPHER_ORDER, BULK_TRANSFER_WINDOW_SIZE,
    HostKeyApprovalCallback, HostKeyPromptInfo, MAX_TRANSFER_REKEY_LIMIT_GB,
    MIN_TRANSFER_REKEY_LIMIT_GB, RuntimeCredentials, SshConnectionFactory, SshSessionProfile,
    build_client_config,
};
pub use terminal::{
    SessionConnectionState, TerminalCommand, TerminalEvent, TerminalSessionHandle,
    spawn_terminal_session,
};
pub use tunnel::{
    TunnelManagerService, TunnelRunState, TunnelSpec, TunnelStatusSnapshot,
};
pub use vault::VaultService;
