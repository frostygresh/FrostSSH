//! Interactive SSH PTY shell session runner and UI command/event channels.
//!
//! # Session Lifecycle
//!
//! [`spawn_terminal_session`] launches a detached Tokio task that:
//! 1. Connects and authenticates via [`SshConnectionFactory`].
//! 2. Opens an SSH session channel, allocates a PTY (`request_pty`), and launches a shell (`request_shell`).
//! 3. Auto-starts any [`crate::models::TunnelProfile`] entries linked to the host with
//!    `auto_start_with_host == true`, sharing the same SSH connection.
//! 4. Multiplexes UI [`TerminalCommand`] messages (keystrokes, window resizes, disconnect) against
//!    incoming SSH `stdout`/`stderr` bytes via `tokio::select!`.
//! 5. Tears down all attached tunnels and sends an SSH disconnect upon exit or remote EOF/Close.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use russh::ChannelMsg;
use russh::client::Handle;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::models::HostProfile;
use crate::resource_monitor::{
    REMOTE_RESOURCE_POLL_SCRIPT, ResourceMonitorStatus, ResourceParseOutput, ResourceStreamParser,
};
use crate::ssh_client::{
    FrostSshHandler, HostKeyApprovalCallback, RemoteForwardMap, RuntimeCredentials,
    SshConnectionFactory,
};
use crate::tunnel::{ActiveForwardGuard, start_forward_on_handle};
use crate::vault::VaultService;

/// Connection lifecycle states for an interactive SSH terminal session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionConnectionState {
    /// Session is closed cleanly or has not started yet.
    Disconnected,
    /// TCP/SSH handshake, host-key verification, authentication, or PTY setup is in progress.
    Connecting,
    /// Interactive remote shell is active and accepting input.
    Connected,
    /// Session terminated due to a connection, authentication, or PTY/shell setup error.
    Error,
}

/// Commands sent from the UI to a live SSH terminal background task.
#[derive(Debug)]
pub enum TerminalCommand {
    /// Raw UTF-8 / VT escape sequence bytes typed or pasted by the user.
    Input(Vec<u8>),
    /// New terminal grid dimensions in character cells (`cols` x `rows`).
    Resize {
        /// Visible column count (width in characters).
        cols: u32,
        /// Visible row count (height in lines).
        rows: u32,
    },
    /// Enables or disables the background remote CPU/memory/swap resource monitor channel.
    SetResourceMonitor(bool),
    /// Requests a graceful EOF + channel close and SSH disconnect.
    Disconnect,
}

/// Events emitted by a live SSH terminal background task back to the UI.
#[derive(Debug)]
pub enum TerminalEvent {
    /// Raw PTY output bytes (both `Data` and `ExtendedData`) to feed into the VT emulator.
    Output(Vec<u8>),
    /// Lifecycle state transition notification.
    StateChanged(SessionConnectionState),
    /// Non-fatal informational banner (e.g., auto-started tunnel status).
    StatusMessage(String),
    /// Fatal error message emitted prior to transitioning to [`SessionConnectionState::Error`].
    Error(String),
    /// Updated count of host-scoped auto-start tunnels currently piggybacking on this SSH session.
    AttachedTunnelsChanged(usize),
    /// Updated remote CPU/memory/swap monitor status or telemetry snapshot.
    ResourceMonitorUpdated(ResourceMonitorStatus),
}

/// Handle controlling a running SSH terminal task created by [`spawn_terminal_session`].
pub struct TerminalSessionHandle {
    /// Unique identifier for this terminal session tab.
    pub session_id: Uuid,
    cmd_tx: mpsc::UnboundedSender<TerminalCommand>,
}

impl TerminalSessionHandle {
    /// Queues raw input bytes to be written to the remote shell channel.
    pub fn send_input(&self, bytes: Vec<u8>) {
        let _ = self.cmd_tx.send(TerminalCommand::Input(bytes));
    }

    /// Sends an SSH `window-change` notification to update remote PTY dimensions.
    ///
    /// Ignores degenerate zero-sized updates that can occur while a window is minimized.
    pub fn resize(&self, cols: u32, rows: u32) {
        if cols > 0 && rows > 0 {
            let _ = self.cmd_tx.send(TerminalCommand::Resize { cols, rows });
        }
    }

    /// Enables or disables remote CPU/memory/swap telemetry collection on this session.
    pub fn set_resource_monitor(&self, enabled: bool) {
        let _ = self.cmd_tx.send(TerminalCommand::SetResourceMonitor(enabled));
    }

    /// Signals the background session task to close the shell channel, stop attached tunnels,
    /// and disconnect the SSH transport.
    pub fn disconnect(&self) {
        let _ = self.cmd_tx.send(TerminalCommand::Disconnect);
    }
}

/// Running handle for the optional remote resource monitor `exec` channel task.
struct ResourceMonitorTask {
    cancel_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl ResourceMonitorTask {
    /// Spawns a background task that opens a dedicated SSH `exec` channel on `ssh_handle`
    /// and streams parsed Linux `/proc` CPU/memory/swap snapshots to `evt_tx`.
    ///
    /// Failures opening or executing the channel degrade cleanly to
    /// [`ResourceMonitorStatus::Unsupported`] without disturbing the interactive PTY.
    fn spawn(
        ssh_handle: Arc<tokio::sync::Mutex<Handle<FrostSshHandler>>>,
        evt_tx: mpsc::UnboundedSender<TerminalEvent>,
    ) -> Self {
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            let _ = evt_tx.send(TerminalEvent::ResourceMonitorUpdated(
                ResourceMonitorStatus::Connecting,
            ));

            // Acquire the session mutex only long enough to open the exec channel.
            let open_res = tokio::select! {
                _ = &mut cancel_rx => return,
                res = tokio::time::timeout(Duration::from_secs(5), async {
                    let guard = ssh_handle.lock().await;
                    guard.channel_open_session().await
                }) => res,
            };

            let mut monitor_channel = match open_res {
                Ok(Ok(ch)) => ch,
                _ => {
                    let _ = evt_tx.send(TerminalEvent::ResourceMonitorUpdated(
                        ResourceMonitorStatus::Unsupported,
                    ));
                    return;
                }
            };

            let exec_res = tokio::select! {
                _ = &mut cancel_rx => {
                    let _ = monitor_channel.close().await;
                    return;
                }
                res = tokio::time::timeout(
                    Duration::from_secs(5),
                    monitor_channel.exec(true, REMOTE_RESOURCE_POLL_SCRIPT),
                ) => res,
            };

            if !matches!(exec_res, Ok(Ok(()))) {
                let _ = monitor_channel.close().await;
                let _ = evt_tx.send(TerminalEvent::ResourceMonitorUpdated(
                    ResourceMonitorStatus::Unsupported,
                ));
                return;
            }

            let mut parser = ResourceStreamParser::new();
            let mut got_any_snapshot = false;

            loop {
                tokio::select! {
                    biased;
                    _ = &mut cancel_rx => {
                        let _ = monitor_channel.eof().await;
                        let _ = monitor_channel.close().await;
                        return;
                    }
                    msg = monitor_channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                for item in parser.push_bytes(&data) {
                                    match item {
                                        ResourceParseOutput::Snapshot(snap) => {
                                            got_any_snapshot = true;
                                            let _ = evt_tx.send(
                                                TerminalEvent::ResourceMonitorUpdated(
                                                    ResourceMonitorStatus::Active(snap),
                                                ),
                                            );
                                        }
                                        ResourceParseOutput::Unsupported => {
                                            let _ = monitor_channel.close().await;
                                            let _ = evt_tx.send(
                                                TerminalEvent::ResourceMonitorUpdated(
                                                    ResourceMonitorStatus::Unsupported,
                                                ),
                                            );
                                            return;
                                        }
                                    }
                                }
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                                if !got_any_snapshot {
                                    let _ = evt_tx.send(TerminalEvent::ResourceMonitorUpdated(
                                        ResourceMonitorStatus::Unsupported,
                                    ));
                                }
                                return;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Self {
            cancel_tx: Some(cancel_tx),
            join,
        }
    }

    /// Gracefully signals the monitor task to close its SSH channel and awaits termination.
    async fn stop(mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.join).await;
    }
}

/// Spawns an interactive SSH PTY shell session on the Tokio runtime, returning a command handle
/// and an event receiver for terminal output and lifecycle notifications.
///
/// The initial `cols` and `rows` are clamped to a safe minimum (`20` x `5`) when requesting the
/// remote PTY. If `host.startup_command` is non-empty, it is transmitted with a trailing `\r`
/// immediately after the shell opens.
pub fn spawn_terminal_session(
    host: HostProfile,
    cols: u32,
    rows: u32,
    vault: Arc<VaultService>,
    factory: Arc<SshConnectionFactory>,
    runtime_creds: Option<RuntimeCredentials>,
    host_key_callback: Option<HostKeyApprovalCallback>,
) -> (TerminalSessionHandle, mpsc::UnboundedReceiver<TerminalEvent>) {
    let session_id = Uuid::new_v4();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<TerminalCommand>();
    let (evt_tx, evt_rx) = mpsc::unbounded_channel::<TerminalEvent>();

    tokio::spawn(async move {
        let _ = evt_tx.send(TerminalEvent::StateChanged(
            SessionConnectionState::Connecting,
        ));

        let remote_forwards: RemoteForwardMap =
            Arc::new(tokio::sync::RwLock::new(HashMap::new()));

        let ssh_handle = match factory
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
                let msg = format!("{err:#}");
                let _ = evt_tx.send(TerminalEvent::Error(msg.clone()));
                let _ = evt_tx.send(TerminalEvent::Output(
                    format!("\r\n\x1b[31m[Connection failed: {msg}]\x1b[0m\r\n").into_bytes(),
                ));
                let _ = evt_tx.send(TerminalEvent::StateChanged(SessionConnectionState::Error));
                return;
            }
        };

        let mut channel = match ssh_handle.lock().await.channel_open_session().await {
            Ok(ch) => ch,
            Err(err) => {
                let msg = format!("Failed to open SSH session channel: {err}");
                let _ = evt_tx.send(TerminalEvent::Error(msg.clone()));
                let _ = evt_tx.send(TerminalEvent::Output(
                    format!("\r\n\x1b[31m[{msg}]\x1b[0m\r\n").into_bytes(),
                ));
                let _ = evt_tx.send(TerminalEvent::StateChanged(SessionConnectionState::Error));
                return;
            }
        };

        let term_type = {
            let t = host.terminal_type.trim();
            if t.is_empty() {
                vault.get_settings().default_terminal_type
            } else {
                t.to_string()
            }
        };

        // Guard against tiny initial widget sizes before the first layout pass completes.
        let safe_cols = cols.max(20);
        let safe_rows = rows.max(5);

        if let Err(err) = channel
            .request_pty(
                true,
                &term_type,
                safe_cols,
                safe_rows,
                safe_cols * 8,
                safe_rows * 16,
                &[],
            )
            .await
            .context("Failed to request PTY")
        {
            let msg = format!("{err:#}");
            let _ = evt_tx.send(TerminalEvent::Error(msg.clone()));
            let _ = evt_tx.send(TerminalEvent::StateChanged(SessionConnectionState::Error));
            return;
        }

        // Advertise 24-bit RGB capability when Truecolor is enabled in settings.
        // Uses `want_reply = false` so OpenSSH servers without `AcceptEnv COLORTERM` ignore it silently.
        if vault.get_settings().enable_truecolor {
            let _ = channel.set_env(false, "COLORTERM", "truecolor").await;
        }

        if let Err(err) = channel
            .request_shell(true)
            .await
            .context("Failed to start interactive shell")
        {
            let msg = format!("{err:#}");
            let _ = evt_tx.send(TerminalEvent::Error(msg.clone()));
            let _ = evt_tx.send(TerminalEvent::StateChanged(SessionConnectionState::Error));
            return;
        }

        // Start any auto-start tunnels linked to this host on the same SSH transport.
        let mut attached_guards: Vec<ActiveForwardGuard> = Vec::new();
        if !host.id.is_nil() {
            let auto_tunnels: Vec<_> = vault
                .get_tunnels_for_host(host.id)
                .into_iter()
                .filter(|t| t.auto_start_with_host)
                .collect();

            for tunnel in auto_tunnels {
                match start_forward_on_handle(
                    ssh_handle.clone(),
                    remote_forwards.clone(),
                    &tunnel,
                    None,
                )
                .await
                {
                    Ok(guard) => {
                        let _ = evt_tx.send(TerminalEvent::StatusMessage(format!(
                            "Auto-started tunnel '{}' ({})",
                            tunnel.name,
                            tunnel.route_summary()
                        )));
                        attached_guards.push(guard);
                    }
                    Err(err) => {
                        let _ = evt_tx.send(TerminalEvent::StatusMessage(format!(
                            "Failed to auto-start tunnel '{}': {}",
                            tunnel.name, err
                        )));
                    }
                }
            }
            if !attached_guards.is_empty() {
                let _ = evt_tx.send(TerminalEvent::AttachedTunnelsChanged(attached_guards.len()));
            }
        }

        // Record last-connected timestamp only for persisted vault hosts (not ad-hoc quick connects).
        if !host.id.is_nil() && vault.get_host(host.id).is_some() {
            let _ = vault.mark_host_connected(host.id);
        }

        let _ = evt_tx.send(TerminalEvent::StateChanged(
            SessionConnectionState::Connected,
        ));

        // Send the optional startup command with CR to execute it on the interactive PTY.
        if let Some(ref startup) = host.startup_command {
            let cmd_trimmed = startup.trim_end();
            if !cmd_trimmed.is_empty() {
                let mut payload = cmd_trimmed.as_bytes().to_vec();
                payload.push(b'\r');
                let _ = channel.data(&payload[..]).await;
            }
        }

        // Optional background remote CPU/memory/swap monitor channel (toggled on/off by the UI
        // so only the active terminal session polls when enabled).
        let mut monitor_task: Option<ResourceMonitorTask> = None;

        // Main interactive I/O loop: multiplex user commands against remote PTY output.
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(TerminalCommand::Input(data)) => {
                            if !data.is_empty() && channel.data(&data[..]).await.is_err() {
                                break;
                            }
                        }
                        Some(TerminalCommand::Resize { cols, rows }) => {
                            let _ = channel.window_change(cols, rows, cols * 8, rows * 16).await;
                        }
                        Some(TerminalCommand::SetResourceMonitor(enabled)) => {
                            if enabled {
                                if monitor_task
                                    .as_ref()
                                    .is_none_or(|t| t.join.is_finished())
                                {
                                    monitor_task = Some(ResourceMonitorTask::spawn(
                                        ssh_handle.clone(),
                                        evt_tx.clone(),
                                    ));
                                }
                            } else if let Some(task) = monitor_task.take() {
                                // Stop asynchronously so the interactive PTY loop never blocks.
                                tokio::spawn(async move {
                                    task.stop().await;
                                });
                                let _ = evt_tx.send(TerminalEvent::ResourceMonitorUpdated(
                                    ResourceMonitorStatus::Disabled,
                                ));
                            }
                        }
                        Some(TerminalCommand::Disconnect) | None => {
                            let _ = channel.eof().await;
                            let _ = channel.close().await;
                            break;
                        }
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            let _ = evt_tx.send(TerminalEvent::Output(data.to_vec()));
                        }
                        Some(ChannelMsg::ExtendedData { data, .. }) => {
                            let _ = evt_tx.send(TerminalEvent::Output(data.to_vec()));
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                            let _ = evt_tx.send(TerminalEvent::Output(
                                b"\r\n\x1b[33m[Session closed by remote host]\x1b[0m\r\n".to_vec(),
                            ));
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Stop the remote resource monitor and attached port forwards before tearing down SSH.
        if let Some(task) = monitor_task.take() {
            task.stop().await;
        }
        let _ = evt_tx.send(TerminalEvent::ResourceMonitorUpdated(
            ResourceMonitorStatus::Disabled,
        ));
        for guard in attached_guards {
            guard.stop().await;
        }
        let _ = evt_tx.send(TerminalEvent::AttachedTunnelsChanged(0));
        let _ = ssh_handle
            .lock()
            .await
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        let _ = evt_tx.send(TerminalEvent::StateChanged(
            SessionConnectionState::Disconnected,
        ));
    });

    (
        TerminalSessionHandle { session_id, cmd_tx },
        evt_rx,
    )
}
