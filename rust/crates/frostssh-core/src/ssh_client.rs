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
use russh::{Channel, client::Msg};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::models::{AuthMethodType, HostProfile};
use crate::vault::VaultService;

/// Host key metadata presented to the user during Trust-On-First-Use (TOFU) verification
/// or host-key-change warnings.
#[derive(Debug, Clone)]
pub struct HostKeyPromptInfo {
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub is_key_changed: bool,
    pub previous_fingerprint_sha256: Option<String>,
}

/// Ephemeral credentials supplied interactively at connect time (held only in memory).
#[derive(Debug, Clone, Default)]
pub struct RuntimeCredentials {
    pub password: Option<String>,
    pub key_passphrase: Option<String>,
}

/// Async callback invoked when a remote server presents an unknown or changed SSH host key.
pub type HostKeyApprovalCallback =
    Arc<dyn Fn(HostKeyPromptInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Destination mapping for an active remote port forward (`-R`).
#[derive(Debug, Clone)]
pub struct RemoteForwardTarget {
    pub local_host: String,
    pub local_port: u16,
    pub log_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    pub tunnel_name: String,
}

pub type RemoteForwardMap = Arc<RwLock<HashMap<u32, RemoteForwardTarget>>>;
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

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let fingerprint = pubkey.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = pubkey.algorithm().as_str().to_string();
        let settings = self.vault.get_settings();
        let known = self.vault.find_known_host(&self.hostname, self.port);

        if let Some(ref existing) = known
            && existing.fingerprint_sha256 == fingerprint
        {
            return Ok(true);
        }

        if !settings.strict_host_key_checking && known.is_none() {
            let _ = self
                .vault
                .trust_host_key(&self.hostname, self.port, &algorithm, &fingerprint);
            return Ok(true);
        }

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
    pub fn new(vault: Arc<VaultService>) -> Self {
        Self { vault }
    }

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
    pub async fn connect_with_disconnect_reason(
        &self,
        host: &HostProfile,
        runtime_creds: Option<&RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
        remote_forwards: Option<RemoteForwardMap>,
        disconnect_reason: DisconnectReasonSlot,
    ) -> Result<Handle<FrostSshHandler>> {
        let hostname = host.hostname.trim();
        if hostname.is_empty() {
            return Err(anyhow!("Hostname cannot be empty."));
        }

        let mut config = client::Config::default();
        config.inactivity_timeout = None;
        config.channel_buffer_size = 512;
        if host.keep_alive_seconds > 0 {
            config.keepalive_interval = Some(Duration::from_secs(u64::from(host.keep_alive_seconds)));
            config.keepalive_max = 3;
        }
        let config = Arc::new(config);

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
                let effective_passphrase = runtime_creds
                    .and_then(|c| c.key_passphrase.as_deref())
                    .or(vault_passphrase.as_deref());

                let decoded = decode_secret_key(&private_pem, effective_passphrase)
                    .map_err(|e| anyhow!("Failed to unlock SSH private key: {e}"))?;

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
