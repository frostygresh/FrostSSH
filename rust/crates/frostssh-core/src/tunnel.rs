//! SSH port-forwarding tunnel lifecycle management (Local `-L`, Remote `-R`, and SOCKS5 `-D`).
//!
//! # Forwarding Modes & Lifecycle
//!
//! Tunnels can run either **standalone** via [`TunnelManagerService`] (each owning a dedicated SSH
//! session) or **attached** to an interactive terminal session via [`start_forward_on_handle`].
//!
//! - **Local (`-L`)**: Binds a local [`TcpListener`] and opens an SSH `direct-tcpip` channel per
//!   accepted TCP connection.
//! - **Remote (`-R`)**: Sends an SSH `tcpip-forward` global request and registers the bound port in
//!   [`RemoteForwardMap`] so [`FrostSshHandler`] can accept incoming `forwarded-tcpip` channels and
//!   bridge them to the local target. Stopping issues `cancel-tcpip-forward`.
//! - **Dynamic SOCKS5 (`-D`)**: Binds a local [`TcpListener`] implementing RFC 1928 `NO AUTH`
//!   (`0x00`) `CONNECT` (`0x01`) for IPv4, domain-name, and IPv6 destinations over SSH `direct-tcpip`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow};
use chrono::Local;
use russh::client::Handle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::models::{TunnelProfile, TunnelType};
use crate::ssh_client::{
    FrostSshHandler, HostKeyApprovalCallback, RemoteForwardMap, RemoteForwardTarget,
    RuntimeCredentials, SshConnectionFactory,
};
use crate::vault::VaultService;

/// Runtime lifecycle state of a managed SSH tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRunState {
    /// Tunnel is inactive.
    Stopped,
    /// SSH connection or listener binding is in progress.
    Starting,
    /// Tunnel is actively accepting and forwarding connections.
    Running,
    /// Tunnel failed to start; see [`TunnelStatusSnapshot::message`] for details.
    Error,
}

/// Point-in-time status snapshot for a tunnel.
#[derive(Debug, Clone)]
pub struct TunnelStatusSnapshot {
    /// Identifier of the corresponding [`TunnelProfile`].
    pub tunnel_id: Uuid,
    /// Current lifecycle state.
    pub state: TunnelRunState,
    /// Optional status detail (route summary when running, error text on failure).
    pub message: Option<String>,
}

/// Validated port-forwarding specification constructed from a [`TunnelProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelSpec {
    /// Local port forward (`-L`): accept locally on `bind_host:bind_port` and connect remotely to `remote_host:remote_port`.
    Local {
        /// Local interface address to bind.
        bind_host: String,
        /// Local TCP port to bind.
        bind_port: u16,
        /// Destination host reachable from the SSH server.
        remote_host: String,
        /// Destination TCP port reachable from the SSH server.
        remote_port: u16,
    },
    /// Remote port forward (`-R`): listen on the SSH server at `remote_bind_host:remote_bind_port` and forward to `local_target_host:local_target_port`.
    Remote {
        /// Remote server interface to bind (`"*"` normalized to `"0.0.0.0"`).
        remote_bind_host: String,
        /// Remote server TCP port to bind (`0` lets the server allocate an ephemeral port).
        remote_bind_port: u16,
        /// Local destination host to dial on incoming forwarded connections.
        local_target_host: String,
        /// Local destination TCP port to dial.
        local_target_port: u16,
    },
    /// Dynamic SOCKS5 proxy (`-D`): accept SOCKS5 `CONNECT` clients on `bind_host:bind_port`.
    DynamicSocks5 {
        /// Local interface address to bind.
        bind_host: String,
        /// Local TCP port to bind.
        bind_port: u16,
    },
}

impl TunnelSpec {
    /// Normalizes a persisted [`TunnelProfile`] into an executable [`TunnelSpec`].
    ///
    /// Empty bind addresses default to `"127.0.0.1"`; empty or `"*"` remote bind hosts for
    /// [`TunnelType::Remote`] normalize to `"0.0.0.0"`.
    pub fn from_profile(profile: &TunnelProfile) -> Self {
        let local_bind = {
            let s = profile.local_bind_address.trim();
            if s.is_empty() {
                "127.0.0.1".to_string()
            } else {
                s.to_string()
            }
        };

        let remote_host = {
            let s = profile.remote_host.trim();
            if s.is_empty() || s == "*" {
                match profile.tunnel_type {
                    TunnelType::Remote => "0.0.0.0".to_string(),
                    _ => "127.0.0.1".to_string(),
                }
            } else {
                s.to_string()
            }
        };

        match profile.tunnel_type {
            TunnelType::Local => TunnelSpec::Local {
                bind_host: local_bind,
                bind_port: profile.local_port,
                remote_host,
                remote_port: profile.remote_port,
            },
            TunnelType::Remote => TunnelSpec::Remote {
                remote_bind_host: remote_host,
                remote_bind_port: profile.remote_port,
                local_target_host: local_bind,
                local_target_port: profile.local_port,
            },
            TunnelType::Dynamic => TunnelSpec::DynamicSocks5 {
                bind_host: local_bind,
                bind_port: profile.local_port,
            },
        }
    }
}

/// Active forwarding task handle (used by both standalone tunnels and auto-started session tunnels).
///
/// Call [`Self::stop`] to cleanly terminate the local listener task or cancel the remote
/// `tcpip-forward` registration on the SSH server.
pub struct ActiveForwardGuard {
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    remote_cancel: Option<(Arc<tokio::sync::Mutex<Handle<FrostSshHandler>>>, String, u32)>,
}

impl ActiveForwardGuard {
    /// Stops the port forward, aborting any local accept loop and cancelling remote forwarding on
    /// the SSH server if applicable.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some((handle, addr, port)) = self.remote_cancel.take() {
            let _ = handle.lock().await.cancel_tcpip_forward(addr, port).await;
        }
    }
}

/// Starts a single port forward on an existing authenticated SSH [`Handle`].
///
/// # Errors
/// Returns an error if binding the local TCP listener fails (for Local/Dynamic tunnels) or if the
/// SSH server rejects the `tcpip-forward` request (for Remote tunnels).
pub async fn start_forward_on_handle(
    handle: Arc<tokio::sync::Mutex<Handle<FrostSshHandler>>>,
    remote_forwards: RemoteForwardMap,
    profile: &TunnelProfile,
    log_tx: Option<mpsc::UnboundedSender<String>>,
) -> Result<ActiveForwardGuard> {
    let spec = TunnelSpec::from_profile(profile);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let tunnel_name = profile.name.clone();

    match spec {
        TunnelSpec::Local {
            bind_host,
            bind_port,
            remote_host,
            remote_port,
        } => {
            let listener = TcpListener::bind((bind_host.as_str(), bind_port))
                .await
                .with_context(|| format!("Failed to bind local port {bind_host}:{bind_port}"))?;

            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        accept_res = listener.accept() => {
                            let Ok((mut tcp_stream, peer)) = accept_res else {
                                break;
                            };
                            if let Some(ref tx) = log_tx {
                                let _ = tx.send(format!("[{tunnel_name}] Forwarded request from {peer}"));
                            }
                            let handle_c = handle.clone();
                            let remote_host_c = remote_host.clone();
                            let log_tx_c = log_tx.clone();
                            let tname_c = tunnel_name.clone();
                            tokio::spawn(async move {
                                let open_res = {
                                    let h = handle_c.lock().await;
                                    h.channel_open_direct_tcpip(
                                        remote_host_c,
                                        u32::from(remote_port),
                                        peer.ip().to_string(),
                                        u32::from(peer.port()),
                                    )
                                    .await
                                };
                                match open_res {
                                    Ok(channel) => {
                                        let mut ssh_stream = channel.into_stream();
                                        let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut ssh_stream).await;
                                    }
                                    Err(err) => {
                                        if let Some(ref tx) = log_tx_c {
                                            let _ = tx.send(format!("[Warning] Tunnel '{tname_c}' forwarding error: {err}"));
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });

            Ok(ActiveForwardGuard {
                shutdown_tx,
                task: Some(task),
                remote_cancel: None,
            })
        }

        TunnelSpec::Remote {
            remote_bind_host,
            remote_bind_port,
            local_target_host,
            local_target_port,
        } => {
            let bound_port = {
                let h = handle.lock().await;
                h.tcpip_forward(remote_bind_host.clone(), u32::from(remote_bind_port))
                    .await
                    .map_err(|e| anyhow!("Remote tcpip_forward failed: {e}"))?
            };

            // Servers return the allocated port when `remote_bind_port == 0`, or may return 0
            // when honoring an explicit requested port.
            let effective_port = if bound_port > 0 {
                bound_port
            } else {
                u32::from(remote_bind_port)
            };

            {
                let mut map = remote_forwards.write().await;
                map.insert(
                    effective_port,
                    RemoteForwardTarget {
                        local_host: local_target_host,
                        local_port: local_target_port,
                        log_tx,
                        tunnel_name,
                    },
                );
            }

            Ok(ActiveForwardGuard {
                shutdown_tx,
                task: None,
                remote_cancel: Some((handle, remote_bind_host, effective_port)),
            })
        }

        TunnelSpec::DynamicSocks5 {
            bind_host,
            bind_port,
        } => {
            let listener = TcpListener::bind((bind_host.as_str(), bind_port))
                .await
                .with_context(|| format!("Failed to bind SOCKS5 proxy at {bind_host}:{bind_port}"))?;

            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        accept_res = listener.accept() => {
                            let Ok((tcp_stream, peer)) = accept_res else {
                                break;
                            };
                            let handle_c = handle.clone();
                            let log_tx_c = log_tx.clone();
                            let tname_c = tunnel_name.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_socks5_client(tcp_stream, peer, handle_c, &tname_c, log_tx_c.as_ref()).await
                                    && let Some(ref tx) = log_tx_c
                                {
                                    let _ = tx.send(format!("[Warning] SOCKS5 '{tname_c}' error: {err}"));
                                }
                            });
                        }
                    }
                }
            });

            Ok(ActiveForwardGuard {
                shutdown_tx,
                task: Some(task),
                remote_cancel: None,
            })
        }
    }
}

/// Minimal RFC 1928 SOCKS5 `CONNECT` handler forwarding connections over SSH `direct-tcpip`.
///
/// Implements unauthenticated (`0x00`) method negotiation and IPv4 (`0x01`), FQDN (`0x03`), and
/// IPv6 (`0x04`) target address parsing. Rejects unsupported commands with reply `0x07` and
/// unsupported address types with reply `0x08`.
async fn handle_socks5_client(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    handle: Arc<tokio::sync::Mutex<Handle<FrostSshHandler>>>,
    tunnel_name: &str,
    log_tx: Option<&mpsc::UnboundedSender<String>>,
) -> Result<()> {
    // 1. Method Selection Greeting (RFC 1928 §3): VER(0x05) | NMETHODS | METHODS[NMETHODS]
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(anyhow!("Unsupported SOCKS version {}", header[0]));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    // Only NO AUTHENTICATION REQUIRED (0x00) is offered; 0xFF indicates no acceptable methods.
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Err(anyhow!("Client does not support SOCKS5 NO AUTH"));
    }
    stream.write_all(&[0x05, 0x00]).await?;

    // 2. Client Request (RFC 1928 §4): VER(0x05) | CMD | RSV(0x00) | ATYP | DST.ADDR | DST.PORT
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        // Only CONNECT (0x01) is supported; reply REP=0x07 (Command not supported).
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(anyhow!("Unsupported SOCKS5 command {}", req[1]));
    }

    let dest_host = match req[3] {
        // ATYP 0x01: 4-byte IPv4 address.
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        // ATYP 0x03: 1-byte length prefix followed by UTF-8 domain name (resolved on SSH server).
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            String::from_utf8(domain).context("Invalid UTF-8 domain in SOCKS5 request")?
        }
        // ATYP 0x04: 16-byte IPv6 address.
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        // Unknown ATYP; reply REP=0x08 (Address type not supported).
        atyp => {
            stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Err(anyhow!("Unsupported SOCKS5 ATYP {atyp}"));
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let dest_port = u16::from_be_bytes(port_buf);

    if let Some(tx) = log_tx {
        let _ = tx.send(format!(
            "[{tunnel_name}] SOCKS5 CONNECT {dest_host}:{dest_port} from {peer}"
        ));
    }

    let open_res = {
        let h = handle.lock().await;
        h.channel_open_direct_tcpip(
            dest_host.clone(),
            u32::from(dest_port),
            peer.ip().to_string(),
            u32::from(peer.port()),
        )
        .await
    };
    match open_res {
        Ok(channel) => {
            // Reply REP=0x00 (Succeeded) with zeroed IPv4 bind address/port.
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut ssh_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut ssh_stream).await;
            Ok(())
        }
        Err(err) => {
            // Reply REP=0x05 (Connection refused) when the SSH server cannot reach the target.
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(anyhow!("SSH direct-tcpip to {dest_host}:{dest_port} failed: {err}"))
        }
    }
}

/// Owned runtime resources for a standalone tunnel managed by [`TunnelManagerService`].
struct ActiveTunnelHandle {
    ssh_handle: Arc<tokio::sync::Mutex<Handle<FrostSshHandler>>>,
    guard: ActiveForwardGuard,
    profile: TunnelProfile,
}

/// Manages standalone SSH tunnels (Local `-L`, Remote `-R`, Dynamic SOCKS5 `-D`), tracking
/// per-tunnel status snapshots and a bounded ring buffer of timestamped activity logs.
pub struct TunnelManagerService {
    vault: Arc<VaultService>,
    factory: Arc<SshConnectionFactory>,
    active: tokio::sync::Mutex<HashMap<Uuid, ActiveTunnelHandle>>,
    statuses: RwLock<HashMap<Uuid, TunnelStatusSnapshot>>,
    logs: RwLock<Vec<String>>,
}

impl TunnelManagerService {
    /// Creates a new tunnel manager using `vault` to resolve host profiles and `factory` to dial SSH.
    pub fn new(vault: Arc<VaultService>, factory: Arc<SshConnectionFactory>) -> Self {
        Self {
            vault,
            factory,
            active: tokio::sync::Mutex::new(HashMap::new()),
            statuses: RwLock::new(HashMap::new()),
            logs: RwLock::new(Vec::new()),
        }
    }

    /// Returns the latest [`TunnelStatusSnapshot`] for `tunnel_id` (defaults to [`TunnelRunState::Stopped`]).
    pub fn get_status(&self, tunnel_id: Uuid) -> TunnelStatusSnapshot {
        let map = self.statuses.read().expect("tunnel statuses lock");
        map.get(&tunnel_id).cloned().unwrap_or(TunnelStatusSnapshot {
            tunnel_id,
            state: TunnelRunState::Stopped,
            message: None,
        })
    }

    /// Returns the number of standalone tunnels currently in [`TunnelRunState::Running`].
    pub fn active_count(&self) -> usize {
        let map = self.statuses.read().expect("tunnel statuses lock");
        map.values()
            .filter(|s| s.state == TunnelRunState::Running)
            .count()
    }

    /// Returns a cloned copy of the timestamped tunnel activity log (up to 500 recent lines).
    pub fn get_logs(&self) -> Vec<String> {
        self.logs.read().expect("tunnel logs lock").clone()
    }

    /// Clears all buffered tunnel activity log entries.
    pub fn clear_logs(&self) {
        self.logs.write().expect("tunnel logs lock").clear();
    }

    /// Appends a timestamped log line, evicting the oldest entries once the buffer exceeds 500 lines.
    fn push_log(&self, message: &str) {
        let ts = Local::now().format("%H:%M:%S");
        let line = format!("[{ts}] {message}");
        let mut logs = self.logs.write().expect("tunnel logs lock");
        logs.push(line);
        if logs.len() > 500 {
            let drain = logs.len() - 500;
            logs.drain(0..drain);
        }
    }

    fn update_status(&self, tunnel_id: Uuid, state: TunnelRunState, message: Option<String>) {
        let mut map = self.statuses.write().expect("tunnel statuses lock");
        map.insert(
            tunnel_id,
            TunnelStatusSnapshot {
                tunnel_id,
                state,
                message,
            },
        );
    }

    /// Starts a standalone SSH connection and activates the specified port-forwarding tunnel.
    ///
    /// No-ops and returns `Ok(())` if `profile.id` is already active.
    ///
    /// # Errors
    /// Returns an error if the host referenced by `profile.host_profile_id` no longer exists,
    /// SSH connection/authentication fails, or port forwarding setup fails.
    pub async fn start_tunnel(
        self: &Arc<Self>,
        profile: TunnelProfile,
        runtime_creds: Option<RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
    ) -> Result<()> {
        {
            let active = self.active.lock().await;
            if active.contains_key(&profile.id) {
                return Ok(());
            }
        }

        let host = self
            .vault
            .get_host(profile.host_profile_id)
            .ok_or_else(|| anyhow!("The SSH host associated with this tunnel no longer exists."))?;

        self.update_status(
            profile.id,
            TunnelRunState::Starting,
            Some(format!("Connecting to {}...", host.endpoint_display())),
        );
        self.push_log(&format!(
            "Starting tunnel '{}' ({}) via {}...",
            profile.name,
            profile.route_summary(),
            host.name
        ));

        let remote_forwards: RemoteForwardMap =
            Arc::new(tokio::sync::RwLock::new(HashMap::new()));

        let ssh_handle = match self
            .factory
            .connect(
                &host,
                runtime_creds.as_ref(),
                host_key_callback,
                Some(remote_forwards.clone()),
            )
            .await
        {
            Ok(h) => Arc::new(tokio::sync::Mutex::new(h)),
            Err(err) => {
                self.update_status(profile.id, TunnelRunState::Error, Some(err.to_string()));
                self.push_log(&format!(
                    "[Error] Failed to start tunnel '{}': {}",
                    profile.name, err
                ));
                return Err(err);
            }
        };

        // Forward per-connection log messages via a Weak reference so dropping the manager
        // allows the background log collector task to exit cleanly.
        let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
        let self_weak = Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(msg) = log_rx.recv().await {
                if let Some(mgr) = self_weak.upgrade() {
                    mgr.push_log(&msg);
                } else {
                    break;
                }
            }
        });

        let guard = match start_forward_on_handle(
            ssh_handle.clone(),
            remote_forwards,
            &profile,
            Some(log_tx),
        )
        .await
        {
            Ok(g) => g,
            Err(err) => {
                let _ = ssh_handle
                    .lock()
                    .await
                    .disconnect(russh::Disconnect::ByApplication, "", "en")
                    .await;
                self.update_status(profile.id, TunnelRunState::Error, Some(err.to_string()));
                self.push_log(&format!(
                    "[Error] Failed to start tunnel '{}': {}",
                    profile.name, err
                ));
                return Err(err);
            }
        };

        let route = profile.route_summary();
        let name = profile.name.clone();
        let id = profile.id;

        {
            let mut active = self.active.lock().await;
            active.insert(
                id,
                ActiveTunnelHandle {
                    ssh_handle,
                    guard,
                    profile,
                },
            );
        }

        self.update_status(id, TunnelRunState::Running, Some(route.clone()));
        self.push_log(&format!("Tunnel '{name}' is active: {route}"));
        Ok(())
    }

    /// Stops a running standalone tunnel, disconnects its SSH transport, and marks it [`TunnelRunState::Stopped`].
    pub async fn stop_tunnel(&self, tunnel_id: Uuid) {
        let removed = {
            let mut active = self.active.lock().await;
            active.remove(&tunnel_id)
        };

        if let Some(handle) = removed {
            handle.guard.stop().await;
            let _ = handle
                .ssh_handle
                .lock()
                .await
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
            self.push_log(&format!("Stopped tunnel '{}'.", handle.profile.name));
        }

        self.update_status(tunnel_id, TunnelRunState::Stopped, None);
    }

    /// Stops every currently active standalone tunnel (typically invoked during application shutdown).
    pub async fn stop_all(&self) {
        let ids: Vec<Uuid> = {
            let active = self.active.lock().await;
            active.keys().copied().collect()
        };
        for id in ids {
            self.stop_tunnel(id).await;
        }
    }
}
