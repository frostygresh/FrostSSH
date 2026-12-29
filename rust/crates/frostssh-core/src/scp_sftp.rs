use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use chrono::DateTime;
use russh::ChannelMsg;
use russh::client::Handle;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::ls_parser::{
    RemoteFileEntry, TransferProgress, combine_remote_path, escape_posix_arg, parse_remote_ls,
};
use crate::models::{HostProfile, TransferProtocol};
use crate::ssh_client::{
    FrostSshHandler, HostKeyApprovalCallback, RuntimeCredentials, SshConnectionFactory,
};

/// Dual-engine SCP + SFTP transfer and remote browsing service.
///
/// Transfers files via native SFTP (`russh-sftp`) or SCP (`scp -t` / `scp -f` over SSH exec),
/// and browses directories via SFTP with automatic `LC_ALL=C ls -la` fallback for SCP-only servers.
pub struct ScpTransferService {
    factory: Arc<SshConnectionFactory>,
    current_host: Option<HostProfile>,
    ssh_handle: Option<Arc<Handle<FrostSshHandler>>>,
    sftp: Option<SftpSession>,
    sftp_available: bool,
    current_remote_directory: String,
}

impl ScpTransferService {
    pub fn new(factory: Arc<SshConnectionFactory>) -> Self {
        Self {
            factory,
            current_host: None,
            ssh_handle: None,
            sftp: None,
            sftp_available: false,
            current_remote_directory: "/".to_string(),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.ssh_handle.as_ref().is_some_and(|h| !h.is_closed())
    }

    pub fn is_sftp_available(&self) -> bool {
        self.sftp_available && self.sftp.is_some()
    }

    pub fn connected_host(&self) -> Option<&HostProfile> {
        self.current_host.as_ref()
    }

    pub fn current_remote_directory(&self) -> &str {
        &self.current_remote_directory
    }

    /// Connects to `host`, probing the SFTP subsystem while keeping the SSH session active
    /// for SCP transfers and `ls -la` fallback browsing.
    pub async fn connect(
        &mut self,
        host: HostProfile,
        runtime_creds: Option<RuntimeCredentials>,
        host_key_callback: Option<HostKeyApprovalCallback>,
    ) -> Result<String> {
        self.disconnect().await;

        let handle = Arc::new(
            self.factory
                .connect(&host, runtime_creds.as_ref(), host_key_callback, None)
                .await?,
        );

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

    /// Lists entries in `path` and updates `current_remote_directory`.
    pub async fn list_remote_directory(&mut self, path: &str) -> Result<Vec<RemoteFileEntry>> {
        let target = {
            let t = path.trim();
            if t.is_empty() { "/" } else { t }
        };
        let entries = self.list_directory_core(target).await?;
        self.current_remote_directory = target.to_string();
        Ok(entries)
    }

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

        // Fallback: SSH `LC_ALL=C ls -la`
        let handle = self.require_handle()?;
        let cmd = format!("LC_ALL=C ls -la {}", escape_posix_arg(target_path));
        let (stdout, _stderr, _code) = exec_command(&handle, &cmd).await?;
        Ok(parse_remote_ls(&stdout, target_path))
    }

    /// Uploads a single local file into `remote_directory` via SCP or SFTP.
    pub async fn upload_file<F>(
        &self,
        local_file_path: &Path,
        remote_directory: &str,
        protocol: TransferProtocol,
        mut progress: F,
    ) -> Result<()>
    where
        F: FnMut(TransferProgress) + Send,
    {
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

            let mut buf = vec![0u8; 64 * 1024];
            let mut sent: u64 = 0;
            loop {
                let n = local.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                remote.write_all(&buf[..n]).await?;
                sent += n as u64;
                progress(TransferProgress {
                    file_name: file_name.clone(),
                    bytes_transferred: sent,
                    total_bytes,
                    is_upload: true,
                });
            }
            remote.flush().await?;
        } else {
            let handle = self.require_handle()?;
            scp_upload_file(
                &handle,
                local_file_path,
                &remote_path,
                &file_name,
                total_bytes,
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
    pub async fn download_file<F>(
        &self,
        remote_entry: &RemoteFileEntry,
        local_directory: &Path,
        protocol: TransferProtocol,
        mut progress: F,
    ) -> Result<()>
    where
        F: FnMut(TransferProgress) + Send,
    {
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
            let mut local = tokio::fs::File::create(&local_target).await?;

            let mut buf = vec![0u8; 64 * 1024];
            let mut received: u64 = 0;
            loop {
                let n = remote.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                local.write_all(&buf[..n]).await?;
                received += n as u64;
                progress(TransferProgress {
                    file_name: remote_entry.name.clone(),
                    bytes_transferred: received,
                    total_bytes: remote_entry.size_bytes,
                    is_upload: false,
                });
            }
            local.flush().await?;
        } else {
            let handle = self.require_handle()?;
            scp_download_file(
                &handle,
                &remote_entry.full_path,
                &local_target,
                &remote_entry.name,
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
    pub fn upload_directory<'a, F>(
        &'a self,
        local_dir: &'a Path,
        remote_parent: &'a str,
        protocol: TransferProtocol,
        progress: &'a mut F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>
    where
        F: FnMut(TransferProgress) + Send,
    {
        Box::pin(async move {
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
                if path.is_dir() {
                    self.upload_directory(&path, &target_remote, protocol, progress)
                        .await?;
                } else if path.is_file() {
                    self.upload_file(&path, &target_remote, protocol, &mut *progress)
                        .await?;
                }
            }
            Ok(())
        })
    }

    /// Recursively downloads a remote folder and all nested files/subfolders.
    pub fn download_directory<'a, F>(
        &'a self,
        remote_dir: &'a RemoteFileEntry,
        local_parent: &'a Path,
        protocol: TransferProtocol,
        progress: &'a mut F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>
    where
        F: FnMut(TransferProgress) + Send,
    {
        Box::pin(async move {
            let target_local = local_parent.join(&remote_dir.name);
            tokio::fs::create_dir_all(&target_local).await?;

            let children = self.list_directory_core(&remote_dir.full_path).await?;
            for child in children {
                if child.is_directory {
                    self.download_directory(&child, &target_local, protocol, progress)
                        .await?;
                } else {
                    self.download_file(&child, &target_local, protocol, &mut *progress)
                        .await?;
                }
            }
            Ok(())
        })
    }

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

    /// Applies Unix octal permissions (e.g. `644` or `0755`) to a remote file or directory.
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

    fn require_handle(&self) -> Result<Arc<Handle<FrostSshHandler>>> {
        self.ssh_handle
            .as_ref()
            .filter(|h| !h.is_closed())
            .cloned()
            .ok_or_else(|| anyhow!("Not connected to a remote SSH host."))
    }
}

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

/// Buffered reader backed by an unbounded channel fed by a dedicated `ChannelReadHalf`
/// drainer task. Continuously draining `ChannelReadHalf` ensures `russh`'s bounded
/// `ChannelMsg` queue never fills with `WindowAdjusted` notifications during large uploads.
struct ScpChannelReader {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl ScpChannelReader {
    fn spawn(mut read_half: russh::ChannelReadHalf) -> Self {
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(msg) = read_half.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if !data.is_empty() && tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    // Actively drain WindowAdjusted, Success, Failure, ExtendedData, etc.
                    _ => {}
                }
            }
        });
        Self {
            rx,
            buf: Vec::new(),
            pos: 0,
        }
    }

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

    async fn read_byte(&mut self) -> Result<u8> {
        if !self.fill().await? {
            return Err(anyhow!("Unexpected EOF on SCP channel"));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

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

    async fn check_ack(&mut self) -> Result<()> {
        let status = self.read_byte().await?;
        match status {
            0 => Ok(()),
            1 | 2 => {
                let msg = self.read_line_lossy().await.unwrap_or_default();
                Err(anyhow!("SCP error: {}", msg.trim()))
            }
            other => Err(anyhow!("Unexpected SCP status byte: {other}")),
        }
    }
}

/// Pure-Rust SCP sink upload (`scp -t <remote_path>`).
async fn scp_upload_file<F>(
    handle: &Handle<FrostSshHandler>,
    local_path: &Path,
    remote_path: &str,
    file_name: &str,
    total_bytes: u64,
    progress: &mut F,
) -> Result<()>
where
    F: FnMut(TransferProgress) + Send,
{
    let channel = handle.channel_open_session().await?;
    let cmd = format!("scp -t {}", escape_posix_arg(remote_path));
    channel.exec(true, cmd).await?;

    let (read_half, write_half) = channel.split();
    let mut reader = ScpChannelReader::spawn(read_half);
    let mut writer = write_half.make_writer();

    reader.check_ack().await?;

    let header = format!("C0644 {total_bytes} {file_name}\n");
    writer.write_all(header.as_bytes()).await?;
    writer.flush().await?;
    reader.check_ack().await?;

    let mut file = tokio::fs::File::open(local_path).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut sent = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        sent += n as u64;
        progress(TransferProgress {
            file_name: file_name.to_string(),
            bytes_transferred: sent,
            total_bytes,
            is_upload: true,
        });
    }

    // Trailing null byte signals end of file payload in SCP protocol.
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;
    reader.check_ack().await?;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
    Ok(())
}

/// Pure-Rust SCP source download (`scp -f <remote_path>`).
async fn scp_download_file<F>(
    handle: &Handle<FrostSshHandler>,
    remote_path: &str,
    local_target: &Path,
    file_name: &str,
    progress: &mut F,
) -> Result<()>
where
    F: FnMut(TransferProgress) + Send,
{
    let channel = handle.channel_open_session().await?;
    let cmd = format!("scp -f {}", escape_posix_arg(remote_path));
    channel.exec(true, cmd).await?;

    let (read_half, write_half) = channel.split();
    let mut reader = ScpChannelReader::spawn(read_half);
    let mut writer = write_half.make_writer();

    // Send initial NUL ready byte.
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;

    let line = reader.read_line_lossy().await?;
    let trimmed = line.trim_end_matches(['\r', '\n']);

    if let Some(rest) = trimmed
        .strip_prefix('\x01')
        .or_else(|| trimmed.strip_prefix('\x02'))
    {
        return Err(anyhow!("Remote SCP error: {rest}"));
    }

    let Some(rest) = trimmed.strip_prefix('C') else {
        return Err(anyhow!("Unexpected SCP header from server: {trimmed}"));
    };

    let mut parts = rest.splitn(3, ' ');
    let _mode = parts.next().ok_or_else(|| anyhow!("Malformed SCP header"))?;
    let size_str = parts.next().ok_or_else(|| anyhow!("Malformed SCP size"))?;
    let total_bytes: u64 = size_str
        .parse()
        .with_context(|| format!("Invalid SCP file size '{size_str}'"))?;

    // Acknowledge header so server begins sending file bytes.
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;

    let mut file = tokio::fs::File::create(local_target).await?;
    let mut remaining = total_bytes;
    let mut received = 0u64;

    while remaining > 0 {
        let to_read = (remaining as usize).min(64 * 1024);
        let chunk = reader.read_chunk(to_read).await?;
        if chunk.is_empty() {
            return Err(anyhow!("Unexpected EOF during SCP download"));
        }
        file.write_all(&chunk).await?;
        remaining -= chunk.len() as u64;
        received += chunk.len() as u64;
        progress(TransferProgress {
            file_name: file_name.to_string(),
            bytes_transferred: received,
            total_bytes,
            is_upload: false,
        });
    }
    file.flush().await?;

    // Read trailing status byte from server, then send final ACK.
    reader.check_ack().await?;
    writer.write_all(&[0u8]).await?;
    writer.flush().await?;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
    Ok(())
}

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
