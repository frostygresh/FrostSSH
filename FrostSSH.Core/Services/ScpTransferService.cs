using System.Globalization;
using System.Text.RegularExpressions;
using FrostSSH.Core.Models;
using Renci.SshNet;
using Renci.SshNet.Common;
using Renci.SshNet.Sftp;

namespace FrostSSH.Core.Services;

/// <summary>
/// Represents a single file or directory item on a remote SSH host.
/// </summary>
public sealed record RemoteFileEntry(
    string Name,
    string FullPath,
    bool IsDirectory,
    long SizeBytes,
    DateTimeOffset ModifiedAt,
    string Permissions);

/// <summary>
/// Progress update reported while uploading or downloading a file over SCP or SFTP.
/// </summary>
public sealed record TransferProgress(
    string FileName,
    long BytesTransferred,
    long TotalBytes,
    bool IsUpload)
{
    /// <summary>Completion percentage clamped to <c>[0, 100]</c>.</summary>
    public double Percentage => TotalBytes > 0 ? Math.Clamp((double)BytesTransferred / TotalBytes * 100.0, 0, 100) : 0;
}

/// <summary>
/// Parses POSIX `ls -la` output as a fallback when a server allows SSH + SCP but disables the SFTP subsystem.
/// </summary>
public static partial class RemoteLsParser
{
    [GeneratedRegex(@"^([\-dlcbps][rwxstST\-]{9})\+?\s+\d+\s+\S+\s+\S+\s+(\d+)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{2}:\d{2}|\d{4})|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})?)\s+([^\r\n]+)$")]
    private static partial Regex LsLineRegex();

    public static IReadOnlyList<RemoteFileEntry> Parse(string output, string parentPath)
    {
        var entries = new List<RemoteFileEntry>();
        if (string.IsNullOrWhiteSpace(output))
        {
            return entries;
        }

        string normalizedParent = parentPath.TrimEnd('/');
        if (string.IsNullOrEmpty(normalizedParent))
        {
            normalizedParent = "/";
        }

        foreach (string rawLine in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.StartsWith("total ", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Match match = LsLineRegex().Match(line);
            if (!match.Success)
            {
                continue;
            }

            string perms = match.Groups[1].Value;
            long.TryParse(match.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long size);
            string datePart = match.Groups[3].Value.Trim();
            string name = match.Groups[4].Value.Trim();

            if (name is "." or "..")
            {
                continue;
            }

            int arrowIdx = name.IndexOf(" -> ", StringComparison.Ordinal);
            if (arrowIdx > 0)
            {
                name = name[..arrowIdx];
            }

            bool isDir = perms.StartsWith('d');
            string fullPath = normalizedParent == "/" ? "/" + name : $"{normalizedParent}/{name}";

            DateTimeOffset modified = DateTimeOffset.MinValue;
            DateTimeOffset.TryParse(datePart, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out modified);

            entries.Add(new RemoteFileEntry(name, fullPath, isDir, size, modified, perms));
        }

        return entries
            .OrderByDescending(e => e.IsDirectory)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}

/// <summary>
/// Dual-engine SCP + SFTP transfer and remote browsing service.
/// Transfers files via SCP (ScpClient) or SFTP (SftpClient), and browses directories via SFTP
/// with automatic SSH `ls -la` fallback for SCP-only servers.
/// </summary>
public sealed class ScpTransferService : IAsyncDisposable
{
    private readonly SshConnectionFactory _factory;
    private HostProfile? _currentHost;
    private RuntimeCredentials? _runtimeCreds;
    private HostKeyApprovalCallback? _hostKeyCallback;

    private SftpClient? _sftpClient;
    private SshClient? _sshClient;
    private ScpClient? _scpClient;
    private bool _sftpAvailable;

    public bool IsConnected => (_sftpClient?.IsConnected == true) || (_sshClient?.IsConnected == true);
    public bool IsSftpAvailable => _sftpAvailable;
    public HostProfile? ConnectedHost => _currentHost;
    public string CurrentRemoteDirectory { get; private set; } = "/";

    public ScpTransferService(SshConnectionFactory factory)
    {
        _factory = factory;
    }

    /// <summary>
    /// Connects to <paramref name="host"/>, probing SFTP for directory browsing while maintaining an SSH/SCP channel
    /// for SCP transfers and fallback listing on SFTP-disabled servers.
    /// </summary>
    /// <returns>The initial remote working directory path.</returns>
    public async Task<string> ConnectAsync(
        HostProfile host,
        RuntimeCredentials? runtimeCreds = null,
        HostKeyApprovalCallback? hostKeyCallback = null,
        CancellationToken ct = default)
    {
        await DisconnectAsync();

        _currentHost = host;
        _runtimeCreds = runtimeCreds;
        _hostKeyCallback = hostKeyCallback;

        // Try SFTP first for rich browsing, and always connect SSH+SCP for SCP transfers and fallback browsing.
        try
        {
            ConnectionInfo sftpInfo = _factory.CreateConnectionInfo(host, runtimeCreds);
            var sftp = new SftpClient(sftpInfo);
            _factory.AttachHostKeyVerification(sftp, host, hostKeyCallback);
            await sftp.ConnectAsync(ct);
            _sftpClient = sftp;
            _sftpAvailable = true;
            CurrentRemoteDirectory = sftp.WorkingDirectory;
        }
        catch
        {
            _sftpAvailable = false;
            _sftpClient?.Dispose();
            _sftpClient = null;
        }

        ConnectionInfo sshInfo = _factory.CreateConnectionInfo(host, runtimeCreds);
        var ssh = new SshClient(sshInfo);
        _factory.AttachHostKeyVerification(ssh, host, hostKeyCallback);
        await ssh.ConnectAsync(ct);
        _sshClient = ssh;

        if (!_sftpAvailable)
        {
            string pwd = await Task.Run(() => ssh.RunCommand("pwd").Result.Trim(), ct);
            CurrentRemoteDirectory = string.IsNullOrWhiteSpace(pwd) ? "/" : pwd;
        }

        return CurrentRemoteDirectory;
    }

    /// <summary>Lists entries in <paramref name="path"/> and updates <see cref="CurrentRemoteDirectory"/>.</summary>
    public async Task<IReadOnlyList<RemoteFileEntry>> ListRemoteDirectoryAsync(string path, CancellationToken ct = default)
    {
        EnsureConnected();
        string targetPath = string.IsNullOrWhiteSpace(path) ? "/" : path.Trim();
        IReadOnlyList<RemoteFileEntry> entries = await ListDirectoryCoreAsync(targetPath, ct);
        CurrentRemoteDirectory = targetPath;
        return entries;
    }

    private async Task<IReadOnlyList<RemoteFileEntry>> ListDirectoryCoreAsync(string targetPath, CancellationToken ct)
    {
        if (_sftpAvailable && _sftpClient is { IsConnected: true })
        {
            return await Task.Run(() =>
            {
                var results = new List<RemoteFileEntry>();
                foreach (ISftpFile item in _sftpClient.ListDirectory(targetPath))
                {
                    if (item.Name is "." or "..")
                    {
                        continue;
                    }

                    string perms = FormatPermissions(item);
                    results.Add(new RemoteFileEntry(
                        item.Name,
                        item.FullName,
                        item.IsDirectory,
                        item.Length,
                        new DateTimeOffset(item.LastWriteTimeUtc, TimeSpan.Zero),
                        perms));
                }

                return results
                    .OrderByDescending(e => e.IsDirectory)
                    .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }, ct);
        }

        // SCP-only / SSH fallback listing
        string escaped = EscapePosixArg(targetPath);
        string output = await Task.Run(() =>
        {
            using SshCommand cmd = _sshClient!.RunCommand($"LC_ALL=C ls -la {escaped}");
            return cmd.Result;
        }, ct);

        return RemoteLsParser.Parse(output, targetPath);
    }

    /// <summary>Uploads a single local file into <paramref name="remoteDirectory"/> via SCP or SFTP.</summary>
    public async Task UploadFileAsync(
        string localFilePath,
        string remoteDirectory,
        TransferProtocol protocol,
        IProgress<TransferProgress>? progress = null,
        CancellationToken ct = default)
    {
        EnsureConnected();
        var fileInfo = new FileInfo(localFilePath);
        if (!fileInfo.Exists)
        {
            throw new FileNotFoundException("Local file not found.", localFilePath);
        }

        string remotePath = CombineRemotePath(remoteDirectory, fileInfo.Name);

        if (protocol == TransferProtocol.Scp || !_sftpAvailable)
        {
            await EnsureScpConnectedAsync(ct);
            await Task.Run(() =>
            {
                EventHandler<ScpUploadEventArgs> handler = (_, e) =>
                {
                    progress?.Report(new TransferProgress(fileInfo.Name, e.Uploaded, e.Size, IsUpload: true));
                };

                _scpClient!.Uploading += handler;
                try
                {
                    using FileStream fs = File.OpenRead(localFilePath);
                    _scpClient.Upload(fs, remotePath);
                }
                finally
                {
                    _scpClient.Uploading -= handler;
                }
            }, ct);
        }
        else
        {
            await Task.Run(() =>
            {
                using FileStream fs = File.OpenRead(localFilePath);
                _sftpClient!.UploadFile(fs, remotePath, canOverride: true, uploaded =>
                {
                    progress?.Report(new TransferProgress(fileInfo.Name, (long)uploaded, fileInfo.Length, IsUpload: true));
                });
            }, ct);
        }

        progress?.Report(new TransferProgress(fileInfo.Name, fileInfo.Length, fileInfo.Length, IsUpload: true));
    }

    /// <summary>Downloads a single remote file into <paramref name="localDirectory"/> via SCP or SFTP.</summary>
    public async Task DownloadFileAsync(
        RemoteFileEntry remoteEntry,
        string localDirectory,
        TransferProtocol protocol,
        IProgress<TransferProgress>? progress = null,
        CancellationToken ct = default)
    {
        EnsureConnected();
        Directory.CreateDirectory(localDirectory);
        string localTarget = Path.Combine(localDirectory, remoteEntry.Name);

        if (protocol == TransferProtocol.Scp || !_sftpAvailable)
        {
            await EnsureScpConnectedAsync(ct);
            await Task.Run(() =>
            {
                EventHandler<ScpDownloadEventArgs> handler = (_, e) =>
                {
                    progress?.Report(new TransferProgress(remoteEntry.Name, e.Downloaded, e.Size, IsUpload: false));
                };

                _scpClient!.Downloading += handler;
                try
                {
                    using FileStream fs = File.Create(localTarget);
                    _scpClient.Download(remoteEntry.FullPath, fs);
                }
                finally
                {
                    _scpClient.Downloading -= handler;
                }
            }, ct);
        }
        else
        {
            await Task.Run(() =>
            {
                using FileStream fs = File.Create(localTarget);
                _sftpClient!.DownloadFile(remoteEntry.FullPath, fs, downloaded =>
                {
                    progress?.Report(new TransferProgress(remoteEntry.Name, (long)downloaded, remoteEntry.SizeBytes, IsUpload: false));
                });
            }, ct);
        }

        progress?.Report(new TransferProgress(remoteEntry.Name, remoteEntry.SizeBytes, remoteEntry.SizeBytes, IsUpload: false));
    }

    /// <summary>Recursively uploads a local folder and all nested files/subfolders to <paramref name="remoteParentDirectory"/>.</summary>
    public async Task UploadDirectoryAsync(
        string localDirectoryPath,
        string remoteParentDirectory,
        TransferProtocol protocol,
        IProgress<TransferProgress>? progress = null,
        CancellationToken ct = default)
    {
        EnsureConnected();
        var dirInfo = new DirectoryInfo(localDirectoryPath);
        if (!dirInfo.Exists)
        {
            throw new DirectoryNotFoundException($"Local directory not found: {localDirectoryPath}");
        }

        string targetRemoteDir = CombineRemotePath(remoteParentDirectory, dirInfo.Name);
        try
        {
            await CreateRemoteDirectoryAsync(targetRemoteDir, ct);
        }
        catch
        {
            // Directory may already exist on the remote host
        }

        foreach (string file in Directory.GetFiles(localDirectoryPath))
        {
            ct.ThrowIfCancellationRequested();
            await UploadFileAsync(file, targetRemoteDir, protocol, progress, ct);
        }

        foreach (string subDir in Directory.GetDirectories(localDirectoryPath))
        {
            ct.ThrowIfCancellationRequested();
            await UploadDirectoryAsync(subDir, targetRemoteDir, protocol, progress, ct);
        }
    }

    /// <summary>Recursively downloads a remote directory and all nested files/subfolders into <paramref name="localParentDirectory"/>.</summary>
    public async Task DownloadDirectoryAsync(
        RemoteFileEntry remoteDirEntry,
        string localParentDirectory,
        TransferProtocol protocol,
        IProgress<TransferProgress>? progress = null,
        CancellationToken ct = default)
    {
        EnsureConnected();
        string targetLocalDir = Path.Combine(localParentDirectory, remoteDirEntry.Name);
        Directory.CreateDirectory(targetLocalDir);

        IReadOnlyList<RemoteFileEntry> children = await ListDirectoryCoreAsync(remoteDirEntry.FullPath, ct);
        foreach (RemoteFileEntry child in children)
        {
            ct.ThrowIfCancellationRequested();
            if (child.IsDirectory)
            {
                await DownloadDirectoryAsync(child, targetLocalDir, protocol, progress, ct);
            }
            else
            {
                await DownloadFileAsync(child, targetLocalDir, protocol, progress, ct);
            }
        }
    }

    /// <summary>
    /// Resolves the initial local directory for SCP: uses <paramref name="configuredPath"/> if valid and existing,
    /// otherwise falls back to the current Windows user's home folder.
    /// </summary>
    public static string ResolveDefaultLocalDirectory(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath) && Directory.Exists(configuredPath.Trim()))
        {
            return Path.GetFullPath(configuredPath.Trim());
        }

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home) && Directory.Exists(home))
        {
            return home;
        }

        return "C:\\";
    }

    public async Task CreateRemoteDirectoryAsync(string remotePath, CancellationToken ct = default)
    {
        EnsureConnected();
        if (_sftpAvailable && _sftpClient is { IsConnected: true })
        {
            await Task.Run(() => _sftpClient.CreateDirectory(remotePath), ct);
        }
        else
        {
            await Task.Run(() =>
            {
                using SshCommand cmd = _sshClient!.RunCommand($"mkdir -p {EscapePosixArg(remotePath)}");
                if (cmd.ExitStatus != 0)
                {
                    throw new IOException(cmd.Error);
                }
            }, ct);
        }
    }

    public async Task DeleteRemoteEntryAsync(RemoteFileEntry entry, CancellationToken ct = default)
    {
        EnsureConnected();
        if (_sftpAvailable && _sftpClient is { IsConnected: true })
        {
            await Task.Run(() =>
            {
                if (entry.IsDirectory)
                {
                    DeleteSftpDirectoryRecursive(_sftpClient, entry.FullPath);
                }
                else
                {
                    _sftpClient.DeleteFile(entry.FullPath);
                }
            }, ct);
        }
        else
        {
            await Task.Run(() =>
            {
                string flags = entry.IsDirectory ? "-rf" : "-f";
                using SshCommand cmd = _sshClient!.RunCommand($"rm {flags} {EscapePosixArg(entry.FullPath)}");
                if (cmd.ExitStatus != 0)
                {
                    throw new IOException(cmd.Error);
                }
            }, ct);
        }
    }

    public async Task RenameRemoteEntryAsync(string oldPath, string newPath, CancellationToken ct = default)
    {
        EnsureConnected();
        if (_sftpAvailable && _sftpClient is { IsConnected: true })
        {
            await Task.Run(() => _sftpClient.RenameFile(oldPath, newPath), ct);
        }
        else
        {
            await Task.Run(() =>
            {
                using SshCommand cmd = _sshClient!.RunCommand($"mv {EscapePosixArg(oldPath)} {EscapePosixArg(newPath)}");
                if (cmd.ExitStatus != 0)
                {
                    throw new IOException(cmd.Error);
                }
            }, ct);
        }
    }

    /// <summary>Applies Unix octal permissions (e.g. <c>644</c> or <c>0755</c>) to a remote file or directory.</summary>
    public async Task ChangeRemotePermissionsAsync(string remotePath, string octalMode, CancellationToken ct = default)
    {
        EnsureConnected();
        string trimmed = octalMode.Trim();
        if (trimmed.Length is < 3 or > 4 || !trimmed.All(c => c is >= '0' and <= '7'))
        {
            throw new ArgumentException("Permissions must be a 3- or 4-digit octal value (e.g. 644 or 0755).", nameof(octalMode));
        }

        short numericMode = Convert.ToInt16(trimmed, 8);
        if (_sftpAvailable && _sftpClient is { IsConnected: true })
        {
            await Task.Run(() => _sftpClient.ChangePermissions(remotePath, numericMode), ct);
        }
        else
        {
            await Task.Run(() =>
            {
                using SshCommand cmd = _sshClient!.RunCommand($"chmod {trimmed} {EscapePosixArg(remotePath)}");
                if (cmd.ExitStatus != 0)
                {
                    throw new IOException(cmd.Error);
                }
            }, ct);
        }
    }

    private async Task EnsureScpConnectedAsync(CancellationToken ct)
    {
        if (_scpClient is { IsConnected: true })
        {
            return;
        }

        _scpClient?.Dispose();
        ConnectionInfo scpInfo = _factory.CreateConnectionInfo(_currentHost!, _runtimeCreds);
        var scp = new ScpClient(scpInfo, RemotePathTransformation.ShellQuote);
        _factory.AttachHostKeyVerification(scp, _currentHost!, _hostKeyCallback);
        await scp.ConnectAsync(ct);
        _scpClient = scp;
    }

    private static void DeleteSftpDirectoryRecursive(SftpClient client, string path)
    {
        foreach (ISftpFile item in client.ListDirectory(path))
        {
            if (item.Name is "." or "..") continue;
            if (item.IsDirectory)
            {
                DeleteSftpDirectoryRecursive(client, item.FullName);
            }
            else
            {
                client.DeleteFile(item.FullName);
            }
        }

        client.DeleteDirectory(path);
    }

    private static string FormatPermissions(ISftpFile f)
    {
        char type = f.IsDirectory ? 'd' : f.IsSymbolicLink ? 'l' : '-';
        return $"{type}" +
               $"{(f.OwnerCanRead ? 'r' : '-')}{(f.OwnerCanWrite ? 'w' : '-')}{(f.OwnerCanExecute ? 'x' : '-')}" +
               $"{(f.GroupCanRead ? 'r' : '-')}{(f.GroupCanWrite ? 'w' : '-')}{(f.GroupCanExecute ? 'x' : '-')}" +
               $"{(f.OthersCanRead ? 'r' : '-')}{(f.OthersCanWrite ? 'w' : '-')}{(f.OthersCanExecute ? 'x' : '-')}";
    }

    public static string CombineRemotePath(string dir, string name)
    {
        string trimmed = dir.TrimEnd('/');
        return string.IsNullOrEmpty(trimmed) ? "/" + name : $"{trimmed}/{name}";
    }

    public static string GetParentRemotePath(string path)
    {
        string trimmed = path.TrimEnd('/');
        if (string.IsNullOrEmpty(trimmed) || trimmed == "/")
        {
            return "/";
        }

        int lastSlash = trimmed.LastIndexOf('/');
        return lastSlash <= 0 ? "/" : trimmed[..lastSlash];
    }

    private static string EscapePosixArg(string value) =>
        "'" + value.Replace("'", "'\\''") + "'";

    private void EnsureConnected()
    {
        if (!IsConnected)
        {
            throw new InvalidOperationException("Not connected to a remote SSH host.");
        }
    }

    public Task DisconnectAsync()
    {
        try { _scpClient?.Disconnect(); } catch { }
        try { _scpClient?.Dispose(); } catch { }
        _scpClient = null;

        try { _sftpClient?.Disconnect(); } catch { }
        try { _sftpClient?.Dispose(); } catch { }
        _sftpClient = null;

        try { _sshClient?.Disconnect(); } catch { }
        try { _sshClient?.Dispose(); } catch { }
        _sshClient = null;

        _sftpAvailable = false;
        _currentHost = null;
        return Task.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        await DisconnectAsync();
    }
}
