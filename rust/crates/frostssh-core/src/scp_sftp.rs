//! Dual-engine SFTP and pure-Rust SCP file transfer and remote directory browsing service.
//!
//! # Protocol & Concurrency Design
//!
//! - **Dual Engine with Automatic Fallback**: [`ScpTransferService::connect`] probes the remote
//!   `sftp` subsystem on a dedicated channel while keeping the underlying `russh` session open.
//!   Servers without SFTP transparently fall back to POSIX shell commands (`LC_ALL=C ls -la`,
//!   `mkdir -p`, `mv`, `rm`, `chmod`) and pure-Rust SCP (`scp -t` / `scp -f`).
//! - **Background `ChannelReadHalf` Draining**: `russh` pushes `ChannelMsg::WindowAdjusted` into
//!   each channel's bounded message queue during large uploads. If nobody drains `ChannelReadHalf`
//!   continuously, the queue fills up and can stall SSH transport processing. The internal
//!   `ScpChannelReader` spawns a dedicated background drainer that forwards payload bytes over an
//!   unbounded channel while recording remote stderr, exit status, exit signals, window updates,
//!   and early EOF/Close.
//! - **Cancel-Safe SCP Sink Upload & Self-Healing Watchdog**: [`scp_upload_file`] uses partial
//!   `writer.write(&buf[offset..n])` calls (which are cancel-safe inside `tokio::select!`) instead
//!   of `write_all` so cancellation, remote SCP error packets, and a periodic `SCP_SELF_HEAL_WAIT`
//!   watchdog can preempt a blocked write without losing stream alignment. If `russh`'s `ChannelTx`
//!   ever misses a window wakeup (`writable_packet_size() > 0` while pending), dropping and
//!   recreating the writer self-heals the upload.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use chrono::DateTime;
use russh::ChannelMsg;
use russh::client::Handle;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::sync::{mpsc, watch};

use crate::ls_parser::{
    RemoteFileEntry, TransferProgress, combine_remote_path, escape_posix_arg, format_file_size,
    parse_remote_ls,
};
use crate::models::{HostProfile, TransferProtocol};
use crate::ssh_client::{
    DisconnectReasonSlot, FrostSshHandler, HostKeyApprovalCallback, RuntimeCredentials,
    SshConnectionFactory, SshSessionProfile,
};

/// Minimum interval between UI progress callback invocations (~25 updates/sec).
const PROGRESS_THROTTLE: Duration = Duration::from_millis(40);
/// Local disk read/write buffer size (256 KiB) for SCP and SFTP file transfers, reducing
/// Tokio blocking filesystem round-trips during multi-gigabyte copies.
const TRANSFER_IO_BUFFER_SIZE: usize = 256 * 1024;
/// Watchdog tick while waiting for a single SCP chunk write; triggers liveness and writer self-heal checks.
const SCP_SELF_HEAL_WAIT: Duration = Duration::from_secs(5);
/// Maximum time allowed without byte or window-adjustment progress before aborting a stalled transfer.
const TRANSFER_STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Generous timeout for the final remote SCP ACK / SFTP flush while the remote filesystem commits buffers.
const SCP_FINAL_ACK_TIMEOUT: Duration = Duration::from_secs(60);

/// Cooperative cancellation handle for in-flight SCP / SFTP transfers.
///
/// Cheaply cloneable; calling [`Self::cancel`] on any clone wakes all tasks awaiting [`Self::cancelled`].
#[derive(Clone, Debug)]
pub struct TransferCancelToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for TransferCancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferCancelToken {
    /// Creates a new uncancelled token.
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    /// Triggers cancellation for all clones and waiters of this token.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if [`Self::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Asynchronously resolves once this token has been cancelled (immediately if already cancelled).
    ///
    /// Cancel-safe for use inside `tokio::select!`.
    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

/// Resolves when `cancel` is triggered, or remains permanently pending when `cancel` is `None`.
async fn wait_cancelled(cancel: Option<&TransferCancelToken>) {
    match cancel {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending().await,
    }
}

/// Dual-engine SCP + SFTP transfer and remote browsing service.
///
/// Transfers files via native SFTP (`russh-sftp`) or SCP (`scp -t` / `scp -f` over SSH exec),
/// and browses directories via SFTP with automatic `LC_ALL=C ls -la` fallback for SCP-only servers.
pub struct ScpTransferService {
    factory: Arc<SshConnectionFactory>,
    current_host: Option<HostProfile>,
    ssh_handle: Option<Arc<Handle<FrostSshHandler>>>,
    disconnect_reason: DisconnectReasonSlot,
    sftp: Option<SftpSession>,
    sftp_available: bool,
    current_remote_directory: String,
}

impl ScpTransferService {
    /// Creates a disconnected file-transfer service backed by `factory`.
    pub fn new(factory: Arc<SshConnectionFactory>) -> Self {
        Self {
            factory,
            current_host: None,
            ssh_handle: None,
            disconnect_reason: Arc::new(StdMutex::new(None)),
            sftp: None,
            sftp_available: false,
            current_remote_directory: "/".to_string(),
        }
    }

    /// Returns the most recent SSH disconnect or transport error reason captured for the active session.
    pub fn last_disconnect_reason(&self) -> Option<String> {
        self.disconnect_reason.lock().ok().and_then(|g| g.clone())
    }

    /// Returns `true` when an SSH handle is present and has not closed.
    pub fn is_connected(&self) -> bool {
        self.ssh_handle.as_ref().is_some_and(|h| !h.is_closed())
    }

    /// Returns `true` when the remote server accepted the `sftp` subsystem during [`Self::connect`].
    pub fn is_sftp_available(&self) -> bool {
        self.sftp_available && self.sftp.is_some()
    }

    /// Returns the [`HostProfile`] of the currently connected remote server, if any.
    pub fn connected_host(&self) -> Option<&HostProfile> {
        self.current_host.as_ref()
    }

    /// Returns the last successfully listed remote directory path.
    pub fn current_remote_directory(&self) -> &str {
        &self.current_remote_directory
    }

    /// Connects to `host`, probing the SFTP subsystem while keeping the SSH session active
    /// for SCP transfers and `ls -la` fallback browsing.
    ///
    /// Returns the resolved initial remote working directory (canonicalized via SFTP `"."` or `pwd`).
    ///
    /// # Errors
    /// Returns an error if the underlying SSH connection or authentication fails. SFTP subsystem
    /// refusal is non-fatal and automatically degrades to SCP + shell-command browsing.
    pub async fn connect(
        &mut self,
        host: HostProfile,
        runtime_creds: Option<RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
    ) -> Result<String> {
        self.disconnect().await;

        let settings = self.factory.vault().get_settings();
        let transfer_profile = SshSessionProfile::BulkTransfer {
            rekey_limit_gb: settings.transfer_rekey_limit_gb,
            prefer_aes: settings.prefer_aes_for_transfers,
        };
        let disconnect_slot: DisconnectReasonSlot = Arc::new(StdMutex::new(None));
        let handle = Arc::new(
            self.factory
                .connect_with_profile(
                    &host,
                    runtime_creds.as_ref(),
                    host_key_callback,
                    None,
                    disconnect_slot.clone(),
                    transfer_profile,
                )
                .await?,
        );
        self.disconnect_reason = disconnect_slot;

        // Probe SFTP subsystem on a dedicated channel.
        let sftp_res = async {
            let channel = handle.channel_open_session().await?;
            channel.request_subsystem(true, "sftp").await?;
            let sftp = SftpSession::new(channel.into_stream()).await?;
            let cwd = sftp.canonicalize(".").await.unwrap_or_else(|_| "/".to_string());
            Ok::<(SftpSession, String), anyhow::Error>((sftp, cwd))
        }
        .await;

        match sftp_res {
            Ok((sftp, cwd)) => {
                self.sftp = Some(sftp);
                self.sftp_available = true;
                self.current_remote_directory = cwd;
            }
            Err(_) => {
                self.sftp = None;
                self.sftp_available = false;
                let (stdout, _stderr, _code) = exec_command(&handle, "pwd").await.unwrap_or_default();
                let pwd = stdout.trim();
                self.current_remote_directory = if pwd.is_empty() {
                    "/".to_string()
                } else {
                    pwd.to_string()
                };
            }
        }

        self.ssh_handle = Some(handle);
        self.current_host = Some(host);
        Ok(self.current_remote_directory.clone())
    }

    /// Gracefully closes the SFTP subsystem (if open) and disconnects the underlying SSH session.
    pub async fn disconnect(&mut self) {
        if let Some(sftp) = self.sftp.take() {
            let _ = sftp.close().await;
        }
        if let Some(handle) = self.ssh_handle.take() {
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        }
        self.sftp_available = false;
        self.current_host = None;
    }

    /// Lists entries in `path` (sorted directories-first, case-insensitive) and updates
    /// [`Self::current_remote_directory`].
    ///
    /// # Errors
    /// Returns an error if disconnected or if SFTP `read_dir` / fallback `ls -la` fails.
    pub async fn list_remote_directory(&mut self, path: &str) -> Result<Vec<RemoteFileEntry>> {
        let target = {
            let t = path.trim();
            if t.is_empty() { "/" } else { t }
        };
        let entries = self.list_directory_core(target).await?;
        self.current_remote_directory = target.to_string();
        Ok(entries)
    }

    /// Lists `target_path` via SFTP when available, falling back to `LC_ALL=C ls -la` over SSH exec.
    async fn list_directory_core(&self, target_path: &str) -> Result<Vec<RemoteFileEntry>> {
        if let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            let dir = sftp
                .read_dir(target_path)
                .await
                .with_context(|| format!("SFTP read_dir failed for {target_path}"))?;

            let mut results = Vec::new();
            for entry in dir {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let meta = entry.metadata();
                let is_dir = meta.is_dir();
                let size_bytes = meta.size.unwrap_or(0);
                let modified_at = meta
                    .mtime
                    .and_then(|sec| DateTime::from_timestamp(i64::from(sec), 0));
                let permissions = format_unix_mode(meta.permissions.unwrap_or(0), is_dir, meta.is_symlink());
                let full_path = combine_remote_path(target_path, &name);

                results.push(RemoteFileEntry {
                    name,
                    full_path,
                    is_directory: is_dir,
                    size_bytes,
                    modified_at,
                    permissions,
                });
            }

            results.sort_by(|a, b| {
                b.is_directory
                    .cmp(&a.is_directory)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            return Ok(results);
        }

        // Fallback: SSH `LC_ALL=C ls -la` (LC_ALL=C ensures English month names for regex parsing).
        let handle = self.require_handle()?;
        let cmd = format!("LC_ALL=C ls -la {}", escape_posix_arg(target_path));
        let (stdout, _stderr, _code) = exec_command(&handle, &cmd).await?;
        Ok(parse_remote_ls(&stdout, target_path))
    }

    /// Uploads a single local file into `remote_directory` via SCP or SFTP.
    ///
    /// Falls back to SCP automatically if [`TransferProtocol::Sftp`] is requested on a host where
    /// SFTP is unavailable. Invokes `progress` throttled to `PROGRESS_THROTTLE` and once more at
    /// 100% completion.
    ///
    /// # Errors
    /// Returns an error if cancelled, the local file is unreadable, the transfer stalls past
    /// `TRANSFER_STALL_TIMEOUT`, or the remote server reports an SFTP/SCP error.
    pub async fn upload_file<F>(
        &self,
        local_file_path: &Path,
        remote_directory: &str,
        protocol: TransferProtocol,
        cancel: Option<&TransferCancelToken>,
        mut progress: F,
    ) -> Result<()>
    where
        F: FnMut(TransferProgress) + Send,
    {
        if cancel.is_some_and(TransferCancelToken::is_cancelled) {
            return Err(anyhow!("Transfer cancelled."));
        }

        let meta = tokio::fs::metadata(local_file_path)
            .await
            .with_context(|| format!("Local file not found: {}", local_file_path.display()))?;
        let total_bytes = meta.len();
        let file_name = local_file_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("Invalid local file name"))?
            .to_string();
        let remote_path = combine_remote_path(remote_directory, &file_name);

        if protocol == TransferProtocol::Sftp
            && let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            let mut local = tokio::fs::File::open(local_file_path).await?;
            let mut remote = sftp
                .create(&remote_path)
                .await
                .with_context(|| format!("SFTP create failed for {remote_path}"))?;

            let mut buf = vec![0u8; TRANSFER_IO_BUFFER_SIZE];
            let mut sent: u64 = 0;
            let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
            loop {
                let n = local.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                tokio::select! {
                    res = remote.write_all(&buf[..n]) => {
                        res.with_context(|| {
                            format!(
                                "SFTP write failed at {} / {}",
                                format_file_size(sent),
                                format_file_size(total_bytes)
                            )
                        })?;
                    }
                    _ = wait_cancelled(cancel) => {
                        return Err(anyhow!("Transfer cancelled."));
                    }
                    _ = tokio::time::sleep(TRANSFER_STALL_TIMEOUT) => {
                        return Err(anyhow!(
                            "SFTP upload stalled at {} / {} (no progress for {}s; ssh_closed={})",
                            format_file_size(sent),
                            format_file_size(total_bytes),
                            TRANSFER_STALL_TIMEOUT.as_secs(),
                            !self.is_connected()
                        ));
                    }
                }
                sent += n as u64;
                if last_progress.elapsed() >= PROGRESS_THROTTLE {
                    last_progress = Instant::now();
                    progress(TransferProgress {
                        file_name: file_name.clone(),
                        bytes_transferred: sent,
                        total_bytes,
                        is_upload: true,
                    });
                }
            }
            tokio::select! {
                res = remote.flush() => {
                    res.context("SFTP flush failed")?;
                }
                _ = wait_cancelled(cancel) => {
                    return Err(anyhow!("Transfer cancelled."));
                }
                _ = tokio::time::sleep(SCP_FINAL_ACK_TIMEOUT) => {
                    return Err(anyhow!(
                        "SFTP flush timed out after {}s",
                        SCP_FINAL_ACK_TIMEOUT.as_secs()
                    ));
                }
            }
        } else {
            let handle = self.require_handle()?;
            scp_upload_file_inner(
                &handle,
                local_file_path,
                &remote_path,
                &file_name,
                total_bytes,
                cancel,
                Some(&self.disconnect_reason),
                &mut progress,
            )
            .await?;
        }

        progress(TransferProgress {
            file_name,
            bytes_transferred: total_bytes,
            total_bytes,
            is_upload: true,
        });
        Ok(())
    }

    /// Downloads a single remote file into `local_directory` via SCP or SFTP.
    ///
    /// Creates `local_directory` if it does not already exist, falls back to SCP when SFTP is
    /// unavailable, and emits throttled [`TransferProgress`] updates.
    ///
    /// # Errors
    /// Returns an error if cancelled, local file creation fails, the transfer stalls, or the
    /// remote server reports an SFTP/SCP error.
    pub async fn download_file<F>(
        &self,
        remote_entry: &RemoteFileEntry,
        local_directory: &Path,
        protocol: TransferProtocol,
        cancel: Option<&TransferCancelToken>,
        mut progress: F,
    ) -> Result<()>
    where
        F: FnMut(TransferProgress) + Send,
    {
        if cancel.is_some_and(TransferCancelToken::is_cancelled) {
            return Err(anyhow!("Transfer cancelled."));
        }

        tokio::fs::create_dir_all(local_directory).await?;
        let local_target = local_directory.join(&remote_entry.name);

        if protocol == TransferProtocol::Sftp
            && let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            let mut remote = sftp
                .open(&remote_entry.full_path)
                .await
                .with_context(|| format!("SFTP open failed for {}", remote_entry.full_path))?;
            let local_file = tokio::fs::File::create(&local_target).await?;
            let mut local = BufWriter::with_capacity(TRANSFER_IO_BUFFER_SIZE, local_file);

            let mut buf = vec![0u8; TRANSFER_IO_BUFFER_SIZE];
            let mut received: u64 = 0;
            let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
            loop {
                let n = tokio::select! {
                    res = remote.read(&mut buf) => {
                        res.with_context(|| {
                            format!(
                                "SFTP read failed at {} / {}",
                                format_file_size(received),
                                format_file_size(remote_entry.size_bytes)
                            )
                        })?
                    }
                    _ = wait_cancelled(cancel) => {
                        return Err(anyhow!("Transfer cancelled."));
                    }
                    _ = tokio::time::sleep(TRANSFER_STALL_TIMEOUT) => {
                        return Err(anyhow!(
                            "SFTP download stalled at {} / {} (no progress for {}s; ssh_closed={})",
                            format_file_size(received),
                            format_file_size(remote_entry.size_bytes),
                            TRANSFER_STALL_TIMEOUT.as_secs(),
                            !self.is_connected()
                        ));
                    }
                };
                if n == 0 {
                    break;
                }
                local.write_all(&buf[..n]).await?;
                received += n as u64;
                if last_progress.elapsed() >= PROGRESS_THROTTLE {
                    last_progress = Instant::now();
                    progress(TransferProgress {
                        file_name: remote_entry.name.clone(),
                        bytes_transferred: received,
                        total_bytes: remote_entry.size_bytes,
                        is_upload: false,
                    });
                }
            }
            local.flush().await?;
        } else {
            let handle = self.require_handle()?;
            scp_download_file(
                &handle,
                &remote_entry.full_path,
                &local_target,
                &remote_entry.name,
                cancel,
                &mut progress,
            )
            .await?;
        }

        progress(TransferProgress {
            file_name: remote_entry.name.clone(),
            bytes_transferred: remote_entry.size_bytes,
            total_bytes: remote_entry.size_bytes,
            is_upload: false,
        });
        Ok(())
    }

    /// Recursively uploads a local folder and all nested files/subfolders.
    ///
    /// Returns a boxed future to support async recursion across arbitrarily nested directory trees.
    ///
    /// # Errors
    /// Returns an error if cancelled, reading the local directory fails, or any nested file upload fails.
    pub fn upload_directory<'a, F>(
        &'a self,
        local_dir: &'a Path,
        remote_parent: &'a str,
        protocol: TransferProtocol,
        cancel: Option<&'a TransferCancelToken>,
        progress: &'a mut F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>
    where
        F: FnMut(TransferProgress) + Send,
    {
        Box::pin(async move {
            if cancel.is_some_and(TransferCancelToken::is_cancelled) {
                return Err(anyhow!("Transfer cancelled."));
            }
            let folder_name = local_dir
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("Invalid local folder name"))?;
            let target_remote = combine_remote_path(remote_parent, folder_name);
            let _ = self.create_remote_directory(&target_remote).await;

            let mut rd = tokio::fs::read_dir(local_dir).await?;
            let mut entries = Vec::new();
            while let Some(ent) = rd.next_entry().await? {
                entries.push(ent.path());
            }

            for path in entries {
                if cancel.is_some_and(TransferCancelToken::is_cancelled) {
                    return Err(anyhow!("Transfer cancelled."));
                }
                if path.is_dir() {
                    self.upload_directory(&path, &target_remote, protocol, cancel, progress)
                        .await?;
                } else if path.is_file() {
                    self.upload_file(&path, &target_remote, protocol, cancel, &mut *progress)
                        .await?;
                }
            }
            Ok(())
        })
    }

    /// Recursively downloads a remote folder and all nested files/subfolders.
    ///
    /// Returns a boxed future to support async recursion across arbitrarily nested directory trees.
    ///
    /// # Errors
    /// Returns an error if cancelled, listing a remote subdirectory fails, or any nested download fails.
    pub fn download_directory<'a, F>(
        &'a self,
        remote_dir: &'a RemoteFileEntry,
        local_parent: &'a Path,
        protocol: TransferProtocol,
        cancel: Option<&'a TransferCancelToken>,
        progress: &'a mut F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>
    where
        F: FnMut(TransferProgress) + Send,
    {
        Box::pin(async move {
            if cancel.is_some_and(TransferCancelToken::is_cancelled) {
                return Err(anyhow!("Transfer cancelled."));
            }
            let target_local = local_parent.join(&remote_dir.name);
            tokio::fs::create_dir_all(&target_local).await?;

            let children = self.list_directory_core(&remote_dir.full_path).await?;
            for child in children {
                if cancel.is_some_and(TransferCancelToken::is_cancelled) {
                    return Err(anyhow!("Transfer cancelled."));
                }
                if child.is_directory {
                    self.download_directory(&child, &target_local, protocol, cancel, progress)
                        .await?;
                } else {
                    self.download_file(&child, &target_local, protocol, cancel, &mut *progress)
                        .await?;
                }
            }
            Ok(())
        })
    }

    /// Creates a remote directory at `remote_path` using SFTP `mkdir` or fallback `mkdir -p`.
    ///
    /// # Errors
    /// Returns an error if disconnected or if the remote server rejects the directory creation.
    pub async fn create_remote_directory(&self, remote_path: &str) -> Result<()> {
        if let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            sftp.create_dir(remote_path)
                .await
                .with_context(|| format!("SFTP mkdir failed for {remote_path}"))?;
            return Ok(());
        }

        let handle = self.require_handle()?;
        let cmd = format!("mkdir -p {}", escape_posix_arg(remote_path));
        let (_out, err, code) = exec_command(&handle, &cmd).await?;
        if code != 0 {
            return Err(anyhow!("mkdir failed: {}", err.trim()));
        }
        Ok(())
    }

    /// Renames or moves a remote file or directory from `old_path` to `new_path` via SFTP `rename`
    /// or fallback `mv`.
    ///
    /// # Errors
    /// Returns an error if disconnected or if the remote rename fails.
    pub async fn rename_remote_entry(&self, old_path: &str, new_path: &str) -> Result<()> {
        if let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            sftp.rename(old_path, new_path)
                .await
                .with_context(|| format!("SFTP rename failed: {old_path} -> {new_path}"))?;
            return Ok(());
        }

        let handle = self.require_handle()?;
        let cmd = format!(
            "mv {} {}",
            escape_posix_arg(old_path),
            escape_posix_arg(new_path)
        );
        let (_out, err, code) = exec_command(&handle, &cmd).await?;
        if code != 0 {
            return Err(anyhow!("mv failed: {}", err.trim()));
        }
        Ok(())
    }

    /// Deletes a remote file or directory (recursively for directories) via SFTP or fallback `rm`.
    ///
    /// # Errors
    /// Returns an error if disconnected or if deleting the remote entry fails.
    pub async fn delete_remote_entry(&self, entry: &RemoteFileEntry) -> Result<()> {
        if let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            if entry.is_directory {
                delete_sftp_dir_recursive(sftp, &entry.full_path).await?;
            } else {
                sftp.remove_file(&entry.full_path).await?;
            }
            return Ok(());
        }

        let handle = self.require_handle()?;
        let flags = if entry.is_directory { "-rf" } else { "-f" };
        let cmd = format!("rm {flags} {}", escape_posix_arg(&entry.full_path));
        let (_out, err, code) = exec_command(&handle, &cmd).await?;
        if code != 0 {
            return Err(anyhow!("rm failed: {}", err.trim()));
        }
        Ok(())
    }

    /// Applies Unix octal permissions (e.g. `644` or `0755`) to a remote file or directory via SFTP
    /// `set_metadata` or fallback `chmod`.
    ///
    /// # Errors
    /// Returns an error if `octal_mode` is not a 3- or 4-digit octal string, if disconnected, or if
    /// the remote server rejects the permission change.
    pub async fn change_remote_permissions(&self, remote_path: &str, octal_mode: &str) -> Result<()> {
        let trimmed = octal_mode.trim();
        if !(3..=4).contains(&trimmed.len()) || !trimmed.chars().all(|c| ('0'..='7').contains(&c)) {
            return Err(anyhow!(
                "Permissions must be a 3- or 4-digit octal value (e.g. 644 or 0755)."
            ));
        }

        let mode = u32::from_str_radix(trimmed, 8)?;
        if let Some(ref sftp) = self.sftp
            && self.sftp_available
        {
            let mut attrs = FileAttributes::empty();
            attrs.permissions = Some(mode);
            sftp.set_metadata(remote_path, attrs)
                .await
                .with_context(|| format!("SFTP chmod failed for {remote_path}"))?;
            return Ok(());
        }

        let handle = self.require_handle()?;
        let cmd = format!("chmod {trimmed} {}", escape_posix_arg(remote_path));
        let (_out, err, code) = exec_command(&handle, &cmd).await?;
        if code != 0 {
            return Err(anyhow!("chmod failed: {}", err.trim()));
        }
        Ok(())
    }

    /// Returns a cloned handle to the active SSH connection or an error if not connected.
    fn require_handle(&self) -> Result<Arc<Handle<FrostSshHandler>>> {
        self.ssh_handle
            .as_ref()
            .filter(|h| !h.is_closed())
            .cloned()
            .ok_or_else(|| anyhow!("Not connected to a remote SSH host."))
    }
}

/// Recursively deletes a remote directory and all its descendants over SFTP (depth-first).
fn delete_sftp_dir_recursive<'a>(
    sftp: &'a SftpSession,
    path: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let entries = sftp.read_dir(path).await?;
        for entry in entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let child_path = combine_remote_path(path, &name);
            if entry.metadata().is_dir() {
                delete_sftp_dir_recursive(sftp, &child_path).await?;
            } else {
                sftp.remove_file(&child_path).await?;
            }
        }
        sftp.remove_dir(path).await?;
        Ok(())
    })
}

/// Runs a single command on an SSH exec channel and returns `(stdout, stderr, exit_code)`.
async fn exec_command(handle: &Handle<FrostSshHandler>, command: &str) -> Result<(String, String, u32)> {
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, command).await?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 0u32;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => exit_code = exit_status,
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    Ok((
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
    ))
}

/// Shared out-of-band telemetry captured by [`ScpChannelReader`]'s background drainer task.
///
/// Allows upload/download error messages to include remote stderr, exit status/signal, SSH window
/// adjustment counters, and EOF/Close state without needing to lock or consume the channel reader.
struct ScpChannelDiagnostics {
    closed: AtomicBool,
    eof_seen: AtomicBool,
    close_seen: AtomicBool,
    last_window_size: AtomicU32,
    window_adjust_count: AtomicU64,
    exit_status: StdMutex<Option<u32>>,
    exit_signal: StdMutex<Option<String>>,
    stderr: StdMutex<String>,
}

impl ScpChannelDiagnostics {
    fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            eof_seen: AtomicBool::new(false),
            close_seen: AtomicBool::new(false),
            last_window_size: AtomicU32::new(0),
            window_adjust_count: AtomicU64::new(0),
            exit_status: StdMutex::new(None),
            exit_signal: StdMutex::new(None),
            stderr: StdMutex::new(String::new()),
        }
    }

    /// Formats available remote exit status, signal, and stderr into a concise parenthetical suffix.
    fn format_suffix(&self) -> String {
        let mut parts = Vec::new();
        if let Ok(guard) = self.exit_status.lock()
            && let Some(code) = *guard
        {
            parts.push(format!("exit_status={code}"));
        }
        if let Ok(guard) = self.exit_signal.lock()
            && let Some(ref sig) = *guard
        {
            parts.push(format!("signal={sig}"));
        }
        if let Ok(guard) = self.stderr.lock() {
            let trimmed = guard.trim();
            if !trimmed.is_empty() {
                parts.push(format!("stderr=\"{trimmed}\""));
            }
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        }
    }

    /// Formats comprehensive channel/transport state for unexpected close or write failure errors.
    fn format_close_diagnostics(
        &self,
        ssh_closed: bool,
        disconnect_reason: Option<&DisconnectReasonSlot>,
    ) -> String {
        let mut parts = vec![
            format!("ssh_closed={ssh_closed}"),
            format!("eof={}", self.eof_seen.load(Ordering::Acquire)),
            format!("close={}", self.close_seen.load(Ordering::Acquire)),
            format!(
                "window_adjusts={}",
                self.window_adjust_count.load(Ordering::Relaxed)
            ),
            format!(
                "last_window={}",
                self.last_window_size.load(Ordering::Relaxed)
            ),
        ];
        if let Some(slot) = disconnect_reason
            && let Ok(guard) = slot.lock()
            && let Some(ref reason) = *guard
        {
            parts.push(format!("disconnect=\"{reason}\""));
        }
        if let Ok(guard) = self.exit_status.lock()
            && let Some(code) = *guard
        {
            parts.push(format!("exit_status={code}"));
        }
        if let Ok(guard) = self.exit_signal.lock()
            && let Some(ref sig) = *guard
        {
            parts.push(format!("signal={sig}"));
        }
        if let Ok(guard) = self.stderr.lock() {
            let trimmed = guard.trim();
            if !trimmed.is_empty() {
                parts.push(format!("stderr=\"{trimmed}\""));
            }
        }
        format!(" [{}]", parts.join(", "))
    }
}

/// Buffered reader backed by an unbounded channel fed by a dedicated `ChannelReadHalf`
/// drainer task. Continuously draining `ChannelReadHalf` ensures `russh`'s bounded
/// `ChannelMsg` queue never fills with `WindowAdjusted` notifications during large uploads,
/// while simultaneously capturing remote stderr, exit status, window updates, and early EOF/Close.
struct ScpChannelReader {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
    diag: Arc<ScpChannelDiagnostics>,
}

impl ScpChannelReader {
    /// Spawns a background task that drains `read_half` until `ChannelMsg::Close` or drop.
    fn spawn(mut read_half: russh::ChannelReadHalf) -> Self {
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let diag = Arc::new(ScpChannelDiagnostics::new());
        let diag_bg = diag.clone();

        tokio::spawn(async move {
            let mut data_tx = Some(tx);
            while let Some(msg) = read_half.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if !data.is_empty()
                            && let Some(ref sender) = data_tx
                            && sender.send(data.to_vec()).is_err()
                        {
                            data_tx = None;
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext: 1 } => {
                        // Cap buffered stderr at 4 KiB to prevent unbounded memory growth.
                        if !data.is_empty()
                            && let Ok(mut stderr) = diag_bg.stderr.lock()
                            && stderr.len() < 4096
                        {
                            stderr.push_str(&String::from_utf8_lossy(&data));
                        }
                    }
                    ChannelMsg::WindowAdjusted { new_size } => {
                        diag_bg.last_window_size.store(new_size, Ordering::Relaxed);
                        diag_bg.window_adjust_count.fetch_add(1, Ordering::Relaxed);
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        if let Ok(mut slot) = diag_bg.exit_status.lock() {
                            *slot = Some(exit_status);
                        }
                    }
                    ChannelMsg::ExitSignal {
                        signal_name,
                        error_message,
                        ..
                    } => {
                        if let Ok(mut slot) = diag_bg.exit_signal.lock() {
                            let label = if error_message.trim().is_empty() {
                                format!("{signal_name:?}")
                            } else {
                                format!("{signal_name:?}: {}", error_message.trim())
                            };
                            *slot = Some(label);
                        }
                    }
                    ChannelMsg::Eof => {
                        // Drop data_tx so any active uploader/downloader immediately sees EOF,
                        // but keep draining until Close so ExitStatus and stderr are still captured.
                        data_tx = None;
                        diag_bg.eof_seen.store(true, Ordering::Release);
                        diag_bg.closed.store(true, Ordering::Release);
                    }
                    ChannelMsg::Close => {
                        diag_bg.close_seen.store(true, Ordering::Release);
                        diag_bg.closed.store(true, Ordering::Release);
                        break;
                    }
                    _ => {}
                }
            }
            diag_bg.closed.store(true, Ordering::Release);
        });

        Self {
            rx,
            buf: Vec::new(),
            pos: 0,
            diag,
        }
    }

    fn is_closed(&self) -> bool {
        self.diag.closed.load(Ordering::Acquire)
    }

    fn last_window_size(&self) -> u32 {
        self.diag.last_window_size.load(Ordering::Relaxed)
    }

    fn window_adjust_count(&self) -> u64 {
        self.diag.window_adjust_count.load(Ordering::Relaxed)
    }

    fn diag_suffix(&self) -> String {
        self.diag.format_suffix()
    }

    fn close_diagnostics(
        &self,
        ssh_closed: bool,
        disconnect_reason: Option<&DisconnectReasonSlot>,
    ) -> String {
        self.diag
            .format_close_diagnostics(ssh_closed, disconnect_reason)
    }

    /// Ensures the internal buffer holds at least one unread byte, returning `Ok(false)` on EOF.
    async fn fill(&mut self) -> Result<bool> {
        if self.pos < self.buf.len() {
            return Ok(true);
        }
        self.buf.clear();
        self.pos = 0;
        match self.rx.recv().await {
            Some(chunk) => {
                self.buf = chunk;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Cancel-safe wait for any unexpected remote SCP bytes or channel EOF while uploading.
    ///
    /// Safe to drop mid-poll in `tokio::select!`: `mpsc::UnboundedReceiver::recv` is cancel-safe,
    /// and any already-buffered bytes are returned immediately before awaiting the channel.
    async fn recv_during_upload(&mut self) -> Option<Vec<u8>> {
        if self.pos < self.buf.len() {
            let rest = self.buf[self.pos..].to_vec();
            self.buf.clear();
            self.pos = 0;
            return Some(rest);
        }
        self.rx.recv().await
    }

    /// Reads a single byte from the SCP channel, failing on unexpected EOF.
    async fn read_byte(&mut self) -> Result<u8> {
        if !self.fill().await? {
            return Err(anyhow!(
                "Unexpected EOF on SCP channel{}",
                self.diag_suffix()
            ));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Reads until `\n` (inclusive) or EOF, decoding lossily as UTF-8.
    async fn read_line_lossy(&mut self) -> Result<String> {
        let mut line = Vec::new();
        loop {
            if !self.fill().await? {
                break;
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            line.push(b);
            if b == b'\n' {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Reads up to `max_len` bytes of SCP payload data, returning an empty `Vec` on EOF.
    async fn read_chunk(&mut self, max_len: usize) -> Result<Vec<u8>> {
        if !self.fill().await? {
            return Ok(Vec::new());
        }
        let avail = self.buf.len() - self.pos;
        let take = avail.min(max_len);
        let out = self.buf[self.pos..self.pos + take].to_vec();
        self.pos += take;
        Ok(out)
    }

    /// Awaits a single-byte SCP protocol acknowledgement (`0x00` = OK, `0x01` = warning/error,
    /// `0x02` = fatal error followed by a newline-terminated message).
    async fn check_ack_with_timeout(
        &mut self,
        timeout: Duration,
        cancel: Option<&TransferCancelToken>,
    ) -> Result<()> {
        let status = tokio::select! {
            res = self.read_byte() => res?,
            _ = wait_cancelled(cancel) => return Err(anyhow!("Transfer cancelled.")),
            _ = tokio::time::sleep(timeout) => {
                return Err(anyhow!(
                    "Timed out waiting for remote SCP acknowledgement after {}s{}",
                    timeout.as_secs(),
                    self.diag_suffix()
                ));
            }
        };
        match status {
            0 => Ok(()),
            1 | 2 => {
                let msg = tokio::time::timeout(Duration::from_secs(2), self.read_line_lossy())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                let detail = msg.trim();
                if detail.is_empty() {
                    Err(anyhow!("Remote SCP error{}", self.diag_suffix()))
                } else {
                    Err(anyhow!("SCP error: {detail}"))
                }
            }
            other => Err(anyhow!(
                "Unexpected SCP status byte: {other}{}",
                self.diag_suffix()
            )),
        }
    }

    /// Formats an unsolicited remote SCP packet received mid-upload (e.g., disk full or permission
    /// denied error frames `0x01`/`0x02` emitted by `scp -t`), reading any remaining line tail.
    async fn format_unexpected_upload_bytes(&mut self, first_chunk: Vec<u8>) -> String {
        let mut combined = first_chunk;
        if !combined.contains(&b'\n')
            && let Ok(Ok(tail)) =
                tokio::time::timeout(Duration::from_millis(500), self.read_line_lossy()).await
        {
            combined.extend_from_slice(tail.as_bytes());
        }
        match combined.first().copied() {
            Some(1 | 2) => {
                let msg = String::from_utf8_lossy(&combined[1..]).trim().to_string();
                if msg.is_empty() {
                    format!("Remote SCP error{}", self.diag_suffix())
                } else {
                    format!("Remote SCP error: {msg}")
                }
            }
            Some(b) => format!(
                "Unexpected remote SCP response byte {b}: {:?}{}",
                String::from_utf8_lossy(&combined),
                self.diag_suffix()
            ),
            None => format!("Remote SCP channel closed unexpectedly{}", self.diag_suffix()),
        }
    }
}

/// Pure-Rust SCP sink upload (`scp -t <remote_path>`).
///
/// Uses cancel-safe chunk writes multiplexed against live remote channel events (SCP errors,
/// stderr, EOF/Close), cooperative cancellation, and a self-healing stall watchdog so a remote
/// error or `ChannelTx` wakeup race can never silently hang the transfer.
///
/// # Errors
/// Returns an error if opening the SSH exec channel fails, the remote `scp -t` process rejects
/// the handshake or file header, the transfer is cancelled, the writer stalls past
/// `TRANSFER_STALL_TIMEOUT`, or the final acknowledgement fails.
pub async fn scp_upload_file<H, F>(
    handle: &Handle<H>,
    local_path: &Path,
    remote_path: &str,
    file_name: &str,
    total_bytes: u64,
    cancel: Option<&TransferCancelToken>,
    progress: &mut F,
) -> Result<()>
where
    H: russh::client::Handler,
    F: FnMut(TransferProgress) + Send,
{
    scp_upload_file_inner(
        handle,
        local_path,
        remote_path,
        file_name,
        total_bytes,
        cancel,
        None,
        progress,
    )
    .await
}

/// Internal implementation of [`scp_upload_file`] accepting an optional [`DisconnectReasonSlot`]
/// for enriched close diagnostics.
#[allow(clippy::too_many_arguments)]
async fn scp_upload_file_inner<H, F>(
    handle: &Handle<H>,
    local_path: &Path,
    remote_path: &str,
    file_name: &str,
    total_bytes: u64,
    cancel: Option<&TransferCancelToken>,
    disconnect_reason: Option<&DisconnectReasonSlot>,
    progress: &mut F,
) -> Result<()>
where
    H: russh::client::Handler,
    F: FnMut(TransferProgress) + Send,
{
    let channel = handle.channel_open_session().await?;
    let cmd = format!("scp -t {}", escape_posix_arg(remote_path));
    channel.exec(true, cmd).await?;

    // Split channel so a dedicated background task continuously drains inbound messages
    // (including WindowAdjusted) while we stream payload bytes on write_half.
    let (read_half, write_half) = channel.split();
    let mut reader = ScpChannelReader::spawn(read_half);
    let mut writer = write_half.make_writer();

    // Step 1: Wait for remote `scp -t` initial ready ACK (0x00).
    reader
        .check_ack_with_timeout(TRANSFER_STALL_TIMEOUT, cancel)
        .await?;

    // Step 2: Send SCP file header "C<mode> <size> <filename>\n" and await ACK.
    let header = format!("C0644 {total_bytes} {file_name}\n");
    tokio::select! {
        res = async {
            writer.write_all(header.as_bytes()).await?;
            writer.flush().await
        } => {
            res.context("Failed to send SCP file header")?;
        }
        _ = wait_cancelled(cancel) => {
            let _ = write_half.close().await;
            return Err(anyhow!("Transfer cancelled."));
        }
        _ = tokio::time::sleep(TRANSFER_STALL_TIMEOUT) => {
            let _ = write_half.close().await;
            return Err(anyhow!(
                "Timed out sending SCP header after {}s{}",
                TRANSFER_STALL_TIMEOUT.as_secs(),
                reader.diag_suffix()
            ));
        }
    }
    reader
        .check_ack_with_timeout(TRANSFER_STALL_TIMEOUT, cancel)
        .await?;

    // Step 3: Stream file payload in 256 KiB local reads using cancel-safe partial writes.
    let mut file = tokio::fs::File::open(local_path).await?;
    let mut buf = vec![0u8; TRANSFER_IO_BUFFER_SIZE];
    let mut sent = 0u64;
    let mut last_progress = Instant::now() - PROGRESS_THROTTLE;
    let mut total_recoveries = 0u32;

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }

        let mut offset = 0usize;
        while offset < n {
            let mut stall_start = Instant::now();
            let mut observed_adjusts = reader.window_adjust_count();

            loop {
                // `biased;` prioritizes immediate cancellation and remote errors over writing more
                // bytes, and `writer.write` (single partial write) is cancel-safe if preempted by
                // the `SCP_SELF_HEAL_WAIT` watchdog timer.
                let write_res: Option<std::io::Result<usize>> = tokio::select! {
                    biased;
                    _ = wait_cancelled(cancel) => {
                        let _ = write_half.close().await;
                        return Err(anyhow!("Transfer cancelled."));
                    }
                    maybe_remote = reader.recv_during_upload() => {
                        let _ = write_half.close().await;
                        match maybe_remote {
                            Some(bytes) => {
                                let err_msg = reader.format_unexpected_upload_bytes(bytes).await;
                                return Err(anyhow!(
                                    "{err_msg} (at {} / {})",
                                    format_file_size(sent),
                                    format_file_size(total_bytes)
                                ));
                            }
                            None => {
                                // Briefly yield so a trailing ExitStatus/stderr/DisconnectReason can land.
                                tokio::time::sleep(Duration::from_millis(150)).await;
                                return Err(anyhow!(
                                    "Remote SCP channel closed unexpectedly at {} / {}{}",
                                    format_file_size(sent),
                                    format_file_size(total_bytes),
                                    reader.close_diagnostics(handle.is_closed(), disconnect_reason)
                                ));
                            }
                        }
                    }
                    res = writer.write(&buf[offset..n]) => Some(res),
                    _ = tokio::time::sleep(SCP_SELF_HEAL_WAIT) => None,
                };

                match write_res {
                    Some(Ok(0)) => {
                        let _ = write_half.close().await;
                        return Err(anyhow!(
                            "SCP channel write returned 0 bytes at {} / {}{}",
                            format_file_size(sent),
                            format_file_size(total_bytes),
                            reader.diag_suffix()
                        ));
                    }
                    Some(Ok(written)) => {
                        offset += written;
                        sent += written as u64;
                        break;
                    }
                    Some(Err(err)) => {
                        let _ = write_half.close().await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        return Err(anyhow!(
                            "SCP write failed at {} / {}: {err}{}",
                            format_file_size(sent),
                            format_file_size(total_bytes),
                            reader.close_diagnostics(handle.is_closed(), disconnect_reason)
                        ));
                    }
                    None => {
                        // Self-heal check & stall diagnostics after SCP_SELF_HEAL_WAIT without progress.
                        if handle.is_closed() {
                            return Err(anyhow!(
                                "SSH connection closed unexpectedly at {} / {}{}",
                                format_file_size(sent),
                                format_file_size(total_bytes),
                                reader.close_diagnostics(true, disconnect_reason)
                            ));
                        }
                        if reader.is_closed() {
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            return Err(anyhow!(
                                "Remote SCP channel closed unexpectedly at {} / {}{}",
                                format_file_size(sent),
                                format_file_size(total_bytes),
                                reader.close_diagnostics(handle.is_closed(), disconnect_reason)
                            ));
                        }

                        let writable_now = write_half.writable_packet_size().await;
                        let current_adjusts = reader.window_adjust_count();
                        // Any new WindowAdjusted message means the server is still actively consuming data.
                        if current_adjusts > observed_adjusts {
                            observed_adjusts = current_adjusts;
                            stall_start = Instant::now();
                        }

                        if writable_now > 0 {
                            // ChannelTx had available remote window yet stayed pending; drop it
                            // (which triggers notify_one) and recreate a fresh writer.
                            drop(writer);
                            writer = write_half.make_writer();
                            total_recoveries += 1;
                            tracing::warn!(
                                "Recovered stalled SCP writer at {} / {} (writable_window={}, recoveries={})",
                                sent,
                                total_bytes,
                                writable_now,
                                total_recoveries
                            );
                        }

                        if stall_start.elapsed() >= TRANSFER_STALL_TIMEOUT {
                            let _ = write_half.close().await;
                            return Err(anyhow!(
                                "SCP upload stalled at {} / {} (no progress for {}s; ssh_closed={}, writable_window={}, last_window_adjust={}, window_adjusts={}, recoveries={}){}",
                                format_file_size(sent),
                                format_file_size(total_bytes),
                                TRANSFER_STALL_TIMEOUT.as_secs(),
                                handle.is_closed(),
                                writable_now,
                                reader.last_window_size(),
                                current_adjusts,
                                total_recoveries,
                                reader.diag_suffix()
                            ));
                        }
                    }
                }
            }
        }

        if last_progress.elapsed() >= PROGRESS_THROTTLE {
            last_progress = Instant::now();
            progress(TransferProgress {
                file_name: file_name.to_string(),
                bytes_transferred: sent,
                total_bytes,
                is_upload: true,
            });
        }
    }

    // Step 4: Trailing NUL byte signals end of file payload in the SCP protocol.
    tokio::select! {
        res = async {
            writer.write_all(&[0u8]).await?;
            writer.flush().await
        } => {
            res.context("Failed to send SCP trailing EOF marker")?;
        }
        _ = wait_cancelled(cancel) => {
            let _ = write_half.close().await;
            return Err(anyhow!("Transfer cancelled."));
        }
        _ = tokio::time::sleep(TRANSFER_STALL_TIMEOUT) => {
            let _ = write_half.close().await;
            return Err(anyhow!(
                "Timed out sending SCP end-of-file marker after {}s{}",
                TRANSFER_STALL_TIMEOUT.as_secs(),
                reader.diag_suffix()
            ));
        }
    }

    // Step 5: Await final remote ACK confirming the file was flushed on disk.
    reader
        .check_ack_with_timeout(SCP_FINAL_ACK_TIMEOUT, cancel)
        .await?;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
    Ok(())
}

/// Pure-Rust SCP source download (`scp -f <remote_path>`).
///
/// Executes `scp -f` on a fresh SSH exec channel, parses the remote `C<mode> <size> <name>\n`
/// header, streams `size` bytes into `local_target`, and validates the trailing status byte.
///
/// # Errors
/// Returns an error if the remote header is malformed or indicates an SCP error, the download is
/// cancelled, the channel closes prematurely or stalls past `TRANSFER_STALL_TIMEOUT`, or local
/// file I/O fails.
pub async fn scp_download_file<H, F>(
    handle: &Handle<H>,
    remote_path: &str,
    local_target: &Path,
    file_name: &str,
    cancel: Option<&TransferCancelToken>,
    progress: &mut F,
) -> Result<()>
where
    H: russh::client::Handler,
    F: FnMut(TransferProgress) + Send,
{
    let channel = handle.channel_open_session().await?;
    let cmd = format!("scp -f {}", escape_posix_arg(remote_path));
    channel.exec(true, cmd).await?;

    let (read_half, write_half) = channel.split();
    let mut reader = ScpChannelReader::spawn(read_half);
    let mut writer = write_half.make_writer();

    // Step 1: Send initial NUL ready byte so remote `scp -f` transmits the file header.
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;

    let line = tokio::select! {
        res = reader.read_line_lossy() => res?,
        _ = wait_cancelled(cancel) => {
            let _ = write_half.close().await;
            return Err(anyhow!("Transfer cancelled."));
        }
        _ = tokio::time::sleep(TRANSFER_STALL_TIMEOUT) => {
            let _ = write_half.close().await;
            return Err(anyhow!(
                "Timed out waiting for SCP download header after {}s{}",
                TRANSFER_STALL_TIMEOUT.as_secs(),
                reader.diag_suffix()
            ));
        }
    };
    let trimmed = line.trim_end_matches(['\r', '\n']);

    // Status prefix 0x01/0x02 indicates an error message from remote `scp -f`.
    if let Some(rest) = trimmed
        .strip_prefix('\x01')
        .or_else(|| trimmed.strip_prefix('\x02'))
    {
        return Err(anyhow!("Remote SCP error: {rest}"));
    }

    // Parse "C<mode> <size> <filename>".
    let Some(rest) = trimmed.strip_prefix('C') else {
        return Err(anyhow!(
            "Unexpected SCP header from server: {trimmed}{}",
            reader.diag_suffix()
        ));
    };

    let mut parts = rest.splitn(3, ' ');
    let _mode = parts.next().ok_or_else(|| anyhow!("Malformed SCP header"))?;
    let size_str = parts.next().ok_or_else(|| anyhow!("Malformed SCP size"))?;
    let total_bytes: u64 = size_str
        .parse()
        .with_context(|| format!("Invalid SCP file size '{size_str}'"))?;

    // Step 2: Acknowledge header so server begins sending file bytes.
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;

    // Step 3: Stream exact `total_bytes` payload to disk via a 256 KiB buffered writer to coalesce
    // incoming 32 KiB SSH channel packets into fewer blocking filesystem writes.
    let raw_file = tokio::fs::File::create(local_target).await?;
    let mut file = BufWriter::with_capacity(TRANSFER_IO_BUFFER_SIZE, raw_file);
    let mut remaining = total_bytes;
    let mut received = 0u64;
    let mut last_progress = Instant::now() - PROGRESS_THROTTLE;

    while remaining > 0 {
        let to_read = (remaining as usize).min(TRANSFER_IO_BUFFER_SIZE);
        let chunk = tokio::select! {
            biased;
            _ = wait_cancelled(cancel) => {
                let _ = write_half.close().await;
                return Err(anyhow!("Transfer cancelled."));
            }
            res = reader.read_chunk(to_read) => res?,
            _ = tokio::time::sleep(TRANSFER_STALL_TIMEOUT) => {
                let _ = write_half.close().await;
                return Err(anyhow!(
                    "SCP download stalled at {} / {} (no data for {}s; ssh_closed={}){}",
                    format_file_size(received),
                    format_file_size(total_bytes),
                    TRANSFER_STALL_TIMEOUT.as_secs(),
                    handle.is_closed(),
                    reader.diag_suffix()
                ));
            }
        };
        if chunk.is_empty() {
            return Err(anyhow!(
                "Unexpected EOF during SCP download at {} / {}{}",
                format_file_size(received),
                format_file_size(total_bytes),
                reader.diag_suffix()
            ));
        }
        file.write_all(&chunk).await?;
        remaining -= chunk.len() as u64;
        received += chunk.len() as u64;
        if last_progress.elapsed() >= PROGRESS_THROTTLE {
            last_progress = Instant::now();
            progress(TransferProgress {
                file_name: file_name.to_string(),
                bytes_transferred: received,
                total_bytes,
                is_upload: false,
            });
        }
    }
    file.flush().await?;

    // Step 4: Read trailing status byte from server, then send final ACK.
    reader
        .check_ack_with_timeout(TRANSFER_STALL_TIMEOUT, cancel)
        .await?;
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
    Ok(())
}

/// Converts a POSIX file mode bitmask (from SFTP `FileAttributes`) into a 10-character `ls`-style
/// permission string (e.g., `"drwxr-xr-x"` or `"-rw-r--r--"`).
fn format_unix_mode(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let kind = if is_dir {
        'd'
    } else if is_symlink {
        'l'
    } else {
        '-'
    };
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    let mut s = String::with_capacity(10);
    s.push(kind);
    for (mask, ch) in bits {
        s.push(if (mode & mask) != 0 { ch } else { '-' });
    }
    s
}
