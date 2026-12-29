use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context;
use russh::ChannelMsg;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::models::HostProfile;
use crate::ssh_client::{
    HostKeyApprovalCallback, RemoteForwardMap, RuntimeCredentials, SshConnectionFactory,
};
use crate::tunnel::{ActiveForwardGuard, start_forward_on_handle};
use crate::vault::VaultService;

/// Connection lifecycle states for an interactive SSH terminal session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

/// Commands sent from the UI to a live SSH terminal background task.
#[derive(Debug)]
pub enum TerminalCommand {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Disconnect,
}

/// Events emitted by a live SSH terminal background task back to the UI.
#[derive(Debug)]
pub enum TerminalEvent {
    Output(Vec<u8>),
    StateChanged(SessionConnectionState),
    StatusMessage(String),
    Error(String),
    AttachedTunnelsChanged(usize),
}

/// Handle controlling a running [`SshTerminalSession`] task.
pub struct TerminalSessionHandle {
    pub session_id: Uuid,
    cmd_tx: mpsc::UnboundedSender<TerminalCommand>,
}

impl TerminalSessionHandle {
    pub fn send_input(&self, bytes: Vec<u8>) {
        let _ = self.cmd_tx.send(TerminalCommand::Input(bytes));
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        if cols > 0 && rows > 0 {
            let _ = self.cmd_tx.send(TerminalCommand::Resize { cols, rows });
        }
    }

    pub fn disconnect(&self) {
        let _ = self.cmd_tx.send(TerminalCommand::Disconnect);
    }
}

/// Spawns an interactive SSH PTY shell session on the Tokio runtime, returning a command handle
/// and an event receiver for terminal output and lifecycle notifications.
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

        // Start any auto-start tunnels linked to this host.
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

        if !host.id.is_nil() && vault.get_host(host.id).is_some() {
            let _ = vault.mark_host_connected(host.id);
        }

        let _ = evt_tx.send(TerminalEvent::StateChanged(
            SessionConnectionState::Connected,
        ));

        if let Some(ref startup) = host.startup_command {
            let cmd_trimmed = startup.trim_end();
            if !cmd_trimmed.is_empty() {
                let mut payload = cmd_trimmed.as_bytes().to_vec();
                payload.push(b'\r');
                let _ = channel.data(&payload[..]).await;
            }
        }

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
