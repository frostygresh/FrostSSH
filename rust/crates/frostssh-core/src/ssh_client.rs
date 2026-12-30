//! SSH transport connection factory, TOFU host-key verification, and authentication orchestration.
//!
//! # Key Design Invariants
//!
//! - **Trust-On-First-Use (TOFU)**: [`FrostSshHandler`]'s `check_server_key` compares the server's
//!   SHA-256 host key fingerprint against [`VaultService`]. Exact matches succeed immediately;
//!   when `strict_host_key_checking` is disabled, never-before-seen hosts are auto-trusted while
//!   *changed* host keys always trigger the approval callback (or fail closed if no callback is set).
//! - **Authentication Fallback**: Public-key auth negotiates the strongest server-supported RSA
//!   signature hash (`rsa-sha2-512` / `rsa-sha2-256`) for RSA keys. Password/interactive auth tries
//!   standard `password` auth first and falls back to `keyboard-interactive` for PAM-based OpenSSH
//!   servers.
//! - **Remote Port Forwarding Dispatch**: Incoming `forwarded-tcpip` channels from `-R` tunnels are
//!   looked up by bound port in [`RemoteForwardMap`] and spliced to the local target via
//!   `tokio::io::copy_bidirectional`.
//! - **Disconnect Diagnostics**: Transport errors and remote `SSH_MSG_DISCONNECT` reasons are
//!   recorded in [`DisconnectReasonSlot`] so long-running transfers can surface actionable causes.

use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use russh::client::{
    self, AuthResult, ChannelOpenHandle, DisconnectReason, Handle, KeyboardInteractiveAuthResponse,
};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Channel, Limits, Preferred, cipher, client::Msg};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::models::{AuthMethodType, HostProfile};
use crate::vault::VaultService;

/// Minimum allowed client-side SSH rekey threshold for bulk transfers (1 GiB, matching RFC 4253 §9).
pub const MIN_TRANSFER_REKEY_LIMIT_GB: u32 = 1;
/// Maximum allowed client-side SSH rekey threshold for bulk transfers (16 GiB, staying well inside
/// RFC 4344 / NIST SP 800-38D nonce and block safety bounds for AES-GCM/AES-CTR).
pub const MAX_TRANSFER_REKEY_LIMIT_GB: u32 = 16;
/// SSH channel receive window size (8 MiB) used on [`SshSessionProfile::BulkTransfer`] connections
/// to keep high-bandwidth / higher-latency file downloads saturated.
pub const BULK_TRANSFER_WINDOW_SIZE: u32 = 8 * 1024 * 1024;
/// Per-channel message queue capacity used on [`SshSessionProfile::BulkTransfer`] connections.
pub const BULK_TRANSFER_CHANNEL_BUFFER_SIZE: usize = 1024;

/// Cipher preference list for high-throughput file transfers: prioritizes hardware-accelerated
/// 16-byte AES ciphers (which also unlock OpenSSH's built-in 4 GiB default `RekeyLimit`) while
/// retaining `chacha20-poly1305@openssh.com` as a fallback for AES-disabled servers.
pub const BULK_TRANSFER_CIPHER_ORDER: &[cipher::Name] = &[
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
    cipher::CHACHA20_POLY1305,
];

/// Transport tuning profile applied when constructing a `russh::client::Config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshSessionProfile {
    /// Standard configuration for interactive PTY terminals and SSH port-forwarding tunnels.
    Interactive,
    /// Throughput-oriented configuration for SCP/SFTP file transfer sessions:
    /// raises the client rekey byte threshold, optionally prioritizes AES-GCM/AES-CTR ciphers,
    /// expands the SSH flow-control window to 8 MiB, and enables `TCP_NODELAY`.
    BulkTransfer {
        /// Client-side SSH key re-exchange byte threshold in GiB (clamped to `1..=16`).
        rekey_limit_gb: u32,
        /// When `true`, advertises [`BULK_TRANSFER_CIPHER_ORDER`] ahead of `chacha20-poly1305`.
        prefer_aes: bool,
    },
}

/// Converts a clamped rekey threshold in GiB into a byte count safely across 32-bit and 64-bit targets.
fn rekey_limit_gb_to_bytes(rekey_limit_gb: u32) -> usize {
    let clamped = rekey_limit_gb.clamp(MIN_TRANSFER_REKEY_LIMIT_GB, MAX_TRANSFER_REKEY_LIMIT_GB);
    let bytes = u64::from(clamped).saturating_mul(1u64 << 30);
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

/// Builds a `russh::client::Config` tailored to `host` and `profile`.
///
/// Separated from network I/O so transport tuning (rekey limits, cipher preference, channel window,
/// keepalives, and `TCP_NODELAY`) can be verified directly in unit tests.
pub fn build_client_config(host: &HostProfile, profile: SshSessionProfile) -> client::Config {
    let mut config = client::Config::default();
    // Disable inactivity disconnect so idle terminals and tunnels stay alive indefinitely;
    // liveness is instead managed by explicit SSH keepalive probes below.
    config.inactivity_timeout = None;
    // Generous per-channel message queue to absorb bursts of WindowAdjusted/Data packets.
    config.channel_buffer_size = 512;
    if host.keep_alive_seconds > 0 {
        config.keepalive_interval = Some(Duration::from_secs(u64::from(host.keep_alive_seconds)));
        config.keepalive_max = 3;
    }

    if let SshSessionProfile::BulkTransfer {
        rekey_limit_gb,
        prefer_aes,
    } = profile
    {
        let limit_bytes = rekey_limit_gb_to_bytes(rekey_limit_gb);
        config.limits = Limits {
            rekey_write_limit: limit_bytes,
            rekey_read_limit: limit_bytes,
            rekey_time_limit: Duration::from_secs(3600),
        };
        config.window_size = BULK_TRANSFER_WINDOW_SIZE;
        config.channel_buffer_size = BULK_TRANSFER_CHANNEL_BUFFER_SIZE;
        // Disable Nagle's algorithm so WindowAdjusted, SCP ACKs, and SFTP packets are sent
        // immediately instead of stalling on Nagle + Delayed-ACK interactions.
        config.nodelay = true;
        if prefer_aes {
            let mut preferred = Preferred::default();
            preferred.cipher = Cow::Borrowed(BULK_TRANSFER_CIPHER_ORDER);
            config.preferred = preferred;
        }
    }

    config
}

/// Host key metadata presented to the user during Trust-On-First-Use (TOFU) verification
/// or host-key-change warnings.
#[derive(Debug, Clone)]
pub struct HostKeyPromptInfo {
    /// Remote server hostname or IP address.
    pub hostname: String,
    /// Remote server SSH port.
    pub port: u16,
    /// OpenSSH algorithm name advertised by the server (e.g., `"ssh-ed25519"`).
    pub algorithm: String,
    /// Unpadded Base64 SHA-256 fingerprint of the presented host key (`SHA256:...`).
    pub fingerprint_sha256: String,
    /// `true` when a different fingerprint was previously pinned for this `(hostname, port)` (potential MITM warning).
    pub is_key_changed: bool,
    /// Previously pinned SHA-256 fingerprint when `is_key_changed` is `true`.
    pub previous_fingerprint_sha256: Option<String>,
}

/// Ephemeral credentials supplied interactively at connect time (held only in memory).
#[derive(Debug, Clone, Default)]
pub struct RuntimeCredentials {
    /// Interactive password entered by the user when no stored credential is used.
    pub password: Option<String>,
    /// Interactive passphrase entered to unlock a passphrase-protected private key not storing its passphrase in the vault.
    pub key_passphrase: Option<String>,
}

/// Async callback invoked when a remote server presents an unknown or changed SSH host key.
///
/// Returning `true` trusts and persists the presented key in [`VaultService`]; returning `false`
/// aborts the SSH handshake.
pub type HostKeyApprovalCallback =
    Arc<dyn Fn(HostKeyPromptInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Destination mapping for an active remote port forward (`-R`).
#[derive(Debug, Clone)]
pub struct RemoteForwardTarget {
    /// Local target interface/hostname to dial when the remote server accepts a forwarded connection.
    pub local_host: String,
    /// Local target TCP port to dial.
    pub local_port: u16,
    /// Optional channel for emitting forwarding activity and warning messages to tunnel logs.
    pub log_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    /// Display name of the owning tunnel profile, included in log entries.
    pub tunnel_name: String,
}

/// Shared lookup table mapping remote-bound TCP ports to their local [`RemoteForwardTarget`].
pub type RemoteForwardMap = Arc<RwLock<HashMap<u32, RemoteForwardTarget>>>;

/// Thread-safe slot capturing the most recent `SSH_MSG_DISCONNECT` or transport error reason.
pub type DisconnectReasonSlot = Arc<StdMutex<Option<String>>>;

/// `russh::client::Handler` implementing TOFU host key verification against [`VaultService`]
/// and handling incoming remote port-forwarding channels (`forwarded-tcpip`).
pub struct FrostSshHandler {
    hostname: String,
    port: u16,
    vault: Arc<VaultService>,
    approval_callback: Option<HostKeyApprovalCallback>,
    remote_forwards: RemoteForwardMap,
    disconnect_reason: DisconnectReasonSlot,
}

impl FrostSshHandler {
    /// Creates a new `russh` client handler bound to `(hostname, port)` and backed by `vault`.
    pub fn new(
        hostname: String,
        port: u16,
        vault: Arc<VaultService>,
        approval_callback: Option<HostKeyApprovalCallback>,
        remote_forwards: RemoteForwardMap,
        disconnect_reason: DisconnectReasonSlot,
    ) -> Self {
        Self {
            hostname,
            port,
            vault,
            approval_callback,
            remote_forwards,
            disconnect_reason,
        }
    }
}

impl client::Handler for FrostSshHandler {
    type Error = russh::Error;

    /// Verifies the server's public key using Trust-On-First-Use (TOFU) against [`VaultService`].
    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let fingerprint = pubkey.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = pubkey.algorithm().as_str().to_string();
        let settings = self.vault.get_settings();
        let known = self.vault.find_known_host(&self.hostname, self.port);

        // Fast path: fingerprint matches our previously pinned key for this host:port.
        if let Some(ref existing) = known
            && existing.fingerprint_sha256 == fingerprint
        {
            return Ok(true);
        }

        // Relaxed TOFU: auto-trust brand-new hosts only when strict checking is off.
        // Key mismatches (known.is_some()) still fall through to explicit user approval.
        if !settings.strict_host_key_checking && known.is_none() {
            let _ = self
                .vault
                .trust_host_key(&self.hostname, self.port, &algorithm, &fingerprint);
            return Ok(true);
        }

        // Fail closed when no interactive approval callback is available.
        let Some(ref cb) = self.approval_callback else {
            return Ok(false);
        };

        let prompt_info = HostKeyPromptInfo {
            hostname: self.hostname.clone(),
            port: self.port,
            algorithm: algorithm.clone(),
            fingerprint_sha256: fingerprint.clone(),
            is_key_changed: known.is_some(),
            previous_fingerprint_sha256: known.map(|k| k.fingerprint_sha256),
        };

        let approved = (cb)(prompt_info).await;
        if approved {
            let _ = self
                .vault
                .trust_host_key(&self.hostname, self.port, &algorithm, &fingerprint);
        }
        Ok(approved)
    }

    /// Accepts an incoming remote-forwarded TCP channel (`-R`) and bridges it to its configured
    /// local host/port, rejecting connections on ports not registered in `remote_forwards`.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = {
            let map = self.remote_forwards.read().await;
            map.get(&connected_port).cloned()
        };

        let Some(target) = target else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };

        reply.accept().await;

        if let Some(ref tx) = target.log_tx {
            let _ = tx.send(format!(
                "[{}] Remote forwarded request from {}:{}",
                target.tunnel_name, originator_address, originator_port
            ));
        }

        // Bridge the accepted SSH channel to the local destination asynchronously so the
        // `russh` session event loop is never blocked by per-connection I/O.
        tokio::spawn(async move {
            let addr = format!("{}:{}", target.local_host, target.local_port);
            match TcpStream::connect(&addr).await {
                Ok(mut local_stream) => {
                    let mut ssh_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut local_stream).await;
                }
                Err(err) => {
                    if let Some(ref tx) = target.log_tx {
                        let _ = tx.send(format!(
                            "[Warning] Tunnel '{}' failed to connect local target {}: {}",
                            target.tunnel_name, addr, err
                        ));
                    }
                }
            }
        });

        Ok(())
    }

    /// Captures the disconnect cause into `disconnect_reason` for post-mortem transfer diagnostics.
    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        let formatted = match &reason {
            DisconnectReason::ReceivedDisconnect(info) => format!(
                "remote disconnect ({:?}): {}",
                info.reason_code, info.message
            ),
            DisconnectReason::Error(err) => format!("transport error: {err:?}"),
        };
        if let Ok(mut slot) = self.disconnect_reason.lock() {
            *slot = Some(formatted);
        }
        match reason {
            DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// Connects and authenticates SSH sessions from [`HostProfile`] + [`VaultService`] secrets.
pub struct SshConnectionFactory {
    vault: Arc<VaultService>,
}

impl SshConnectionFactory {
    /// Creates a new connection factory backed by `vault`.
    pub fn new(vault: Arc<VaultService>) -> Self {
        Self { vault }
    }

    /// Returns a reference to the underlying [`VaultService`].
    pub fn vault(&self) -> &Arc<VaultService> {
        &self.vault
    }

    /// Returns `true` when the UI must prompt the user for an SSH password before connecting.
    pub fn needs_runtime_password(&self, host: &HostProfile) -> bool {
        match host.auth_method {
            AuthMethodType::Interactive => true,
            AuthMethodType::Password => host.credential_id.is_none(),
            AuthMethodType::PrivateKey => false,
        }
    }

    /// Returns `true` when the host uses an encrypted SSH key whose passphrase is not stored in the vault.
    pub fn needs_runtime_key_passphrase(&self, host: &HostProfile) -> bool {
        if host.auth_method != AuthMethodType::PrivateKey {
            return false;
        }
        let Some(key_id) = host.ssh_key_id else {
            return false;
        };
        let Some(key) = self.vault.get_ssh_key(key_id) else {
            return false;
        };
        key.has_passphrase
            && key
                .encrypted_passphrase
                .as_deref()
                .is_none_or(str::is_empty)
    }

    /// Opens an authenticated `russh` session to `host`.
    ///
    /// # Errors
    /// Returns an error if the hostname is blank, TCP/SSH handshake times out (20 s), host key
    /// verification is rejected, stored secrets cannot be decrypted, or authentication fails.
    pub async fn connect(
        &self,
        host: &HostProfile,
        runtime_creds: Option<&RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
        remote_forwards: Option<RemoteForwardMap>,
    ) -> Result<Handle<FrostSshHandler>> {
        let slot = Arc::new(StdMutex::new(None));
        self.connect_with_disconnect_reason(
            host,
            runtime_creds,
            host_key_callback,
            remote_forwards,
            slot,
        )
        .await
    }

    /// Opens an authenticated `russh` session to `host`, populating `disconnect_reason`
    /// if the transport later disconnects with an error or remote `SSH_MSG_DISCONNECT`.
    ///
    /// Uses [`SshSessionProfile::Interactive`]. For high-throughput SCP/SFTP sessions, call
    /// [`Self::connect_with_profile`].
    ///
    /// # Errors
    /// Returns an error if the hostname is blank, TCP/SSH handshake times out (20 s), host key
    /// verification is rejected, required vault credentials/keys are missing or fail to unlock,
    /// or the server rejects authentication.
    pub async fn connect_with_disconnect_reason(
        &self,
        host: &HostProfile,
        runtime_creds: Option<&RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
        remote_forwards: Option<RemoteForwardMap>,
        disconnect_reason: DisconnectReasonSlot,
    ) -> Result<Handle<FrostSshHandler>> {
        self.connect_with_profile(
            host,
            runtime_creds,
            host_key_callback,
            remote_forwards,
            disconnect_reason,
            SshSessionProfile::Interactive,
        )
        .await
    }

    /// Opens an authenticated `russh` session to `host` using the specified [`SshSessionProfile`],
    /// populating `disconnect_reason` if the transport later disconnects with an error or remote
    /// `SSH_MSG_DISCONNECT`.
    ///
    /// # Errors
    /// Returns an error if the hostname is blank, TCP/SSH handshake times out (20 s), host key
    /// verification is rejected, required vault credentials/keys are missing or fail to unlock,
    /// or the server rejects authentication.
    pub async fn connect_with_profile(
        &self,
        host: &HostProfile,
        runtime_creds: Option<&RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
        remote_forwards: Option<RemoteForwardMap>,
        disconnect_reason: DisconnectReasonSlot,
        profile: SshSessionProfile,
    ) -> Result<Handle<FrostSshHandler>> {
        let hostname = host.hostname.trim();
        if hostname.is_empty() {
            return Err(anyhow!("Hostname cannot be empty."));
        }

        let config = Arc::new(build_client_config(host, profile));

        let forwards = remote_forwards.unwrap_or_else(|| Arc::new(RwLock::new(HashMap::new())));
        let handler = FrostSshHandler::new(
            hostname.to_string(),
            host.port,
            self.vault.clone(),
            host_key_callback,
            forwards,
            disconnect_reason,
        );

        let addr = (hostname, host.port);
        let mut handle = tokio::time::timeout(
            Duration::from_secs(20),
            client::connect(config, addr, handler),
        )
        .await
        .map_err(|_| anyhow!("Timed out connecting to {}:{}", hostname, host.port))?
        .with_context(|| format!("Failed to establish SSH connection to {}:{}", hostname, host.port))?;

        let mut username = host.username.trim().to_string();

        match host.auth_method {
            AuthMethodType::PrivateKey => {
                let key_id = host.ssh_key_id.ok_or_else(|| {
                    anyhow!("No SSH key selected for this host. Configure an SSH key in host settings.")
                })?;
                let (private_pem, vault_passphrase) = self.vault.reveal_ssh_key(key_id)?;
                // Prefer an interactively entered passphrase over a vault-stored one if both exist.
                let effective_passphrase = runtime_creds
                    .and_then(|c| c.key_passphrase.as_deref())
                    .or(vault_passphrase.as_deref());

                let decoded = decode_secret_key(&private_pem, effective_passphrase)
                    .map_err(|e| anyhow!("Failed to unlock SSH private key: {e}"))?;

                // For RSA keys, query RFC 8308 `server-sig-algs` so OpenSSH 8.8+ (which disables
                // legacy SHA-1 `ssh-rsa` signatures) receives `rsa-sha2-512` / `rsa-sha2-256`.
                let hash_alg = if matches!(decoded.algorithm(), russh::keys::Algorithm::Rsa { .. }) {
                    handle
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .flatten()
                        .or(Some(HashAlg::Sha256))
                } else {
                    None
                };

                let auth = handle
                    .authenticate_publickey(
                        username.clone(),
                        PrivateKeyWithHashAlg::new(Arc::new(decoded), hash_alg),
                    )
                    .await
                    .context("Public-key authentication failed")?;

                if !matches!(auth, AuthResult::Success) {
                    return Err(anyhow!(
                        "SSH server rejected public key authentication for user '{username}'."
                    ));
                }
            }
            AuthMethodType::Password | AuthMethodType::Interactive => {
                let mut password = runtime_creds.and_then(|c| c.password.clone());
                if password.is_none()
                    && host.auth_method == AuthMethodType::Password
                    && let Some(cred_id) = host.credential_id
                {
                    password = Some(self.vault.reveal_credential_password(cred_id)?);
                    if username.is_empty()
                        && let Some(cred) = self.vault.get_credential(cred_id)
                    {
                        username = cred.username;
                    }
                }

                let password = password.ok_or_else(|| {
                    anyhow!("No credentials available for this host. Configure authentication or enter a password.")
                })?;

                // Try standard password authentication first; fall back to keyboard-interactive
                // (many modern OpenSSH PAM configs require keyboard-interactive).
                let pw_res = handle
                    .authenticate_password(username.clone(), password.clone())
                    .await
                    .context("Password authentication failed")?;

                if !matches!(pw_res, AuthResult::Success) {
                    let mut kbd = handle
                        .authenticate_keyboard_interactive_start(username.clone(), None::<String>)
                        .await
                        .context("Keyboard-interactive authentication failed")?;

                    // Bound prompt rounds to guard against misbehaving servers looping forever.
                    let mut attempts = 0;
                    loop {
                        match kbd {
                            KeyboardInteractiveAuthResponse::Success => break,
                            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                                attempts += 1;
                                if attempts > 5 {
                                    return Err(anyhow!(
                                        "Keyboard-interactive authentication exceeded maximum prompt rounds."
                                    ));
                                }
                                let responses = vec![password.clone(); prompts.len()];
                                kbd = handle
                                    .authenticate_keyboard_interactive_respond(responses)
                                    .await
                                    .context("Keyboard-interactive response failed")?;
                            }
                            KeyboardInteractiveAuthResponse::Failure { .. } => {
                                return Err(anyhow!(
                                    "Authentication failed for user '{username}'."
                                ));
                            }
                        }
                    }
                }
            }
        }

        Ok(handle)
    }
}
