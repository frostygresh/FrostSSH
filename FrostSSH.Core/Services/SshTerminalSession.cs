using System.Text;
using FrostSSH.Core.Models;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace FrostSSH.Core.Services;

/// <summary>
/// Connection lifecycle states for an interactive <see cref="SshTerminalSession"/>.
/// </summary>
public enum SessionConnectionState
{
    Disconnected,
    Connecting,
    Connected,
    Error
}

/// <summary>
/// Manages a live SSH interactive shell session (<see cref="SshClient"/> + <see cref="ShellStream"/>),
/// event-driven UTF-8 output decoding, PTY window resizing, and auto-started host tunnels.
/// </summary>
public sealed class SshTerminalSession : IAsyncDisposable
{
    private readonly SshConnectionFactory _factory;
    private readonly VaultService _vault;
    private readonly List<ForwardedPort> _attachedPorts = [];
    private readonly object _readLock = new();
    private readonly Decoder _utf8Decoder = Encoding.UTF8.GetDecoder();
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    private SshClient? _client;
    private ShellStream? _shellStream;

    public Guid SessionId { get; } = Guid.NewGuid();
    public HostProfile Host { get; }
    public SessionConnectionState State { get; private set; } = SessionConnectionState.Disconnected;
    public string? LastError { get; private set; }
    public int ActiveAttachedTunnelCount => _attachedPorts.Count(p => p.IsStarted);

    public event EventHandler<string>? OutputReceived;
    public event EventHandler<SessionConnectionState>? StateChanged;
    public event EventHandler<string>? StatusMessage;

    public SshTerminalSession(HostProfile host, VaultService vault, SshConnectionFactory factory)
    {
        Host = host;
        _vault = vault;
        _factory = factory;
    }

    /// <summary>
    /// Connects to the target SSH host, opens a PTY shell with the configured <c>TERM</c> type and dimensions,
    /// starts any auto-start tunnels linked to this host, and begins streaming output via <see cref="OutputReceived"/>.
    /// </summary>
    public async Task ConnectAsync(
        uint columns,
        uint rows,
        RuntimeCredentials? runtimeCreds = null,
        HostKeyApprovalCallback? hostKeyCallback = null,
        CancellationToken ct = default)
    {
        await DisconnectAsync();

        SetState(SessionConnectionState.Connecting);
        LastError = null;
        lock (_readLock)
        {
            _utf8Decoder.Reset();
        }

        try
        {
            ConnectionInfo connInfo = _factory.CreateConnectionInfo(Host, runtimeCreds);
            var client = new SshClient(connInfo);
            if (Host.KeepAliveSeconds > 0)
            {
                client.KeepAliveInterval = TimeSpan.FromSeconds(Host.KeepAliveSeconds);
            }

            _factory.AttachHostKeyVerification(client, Host, hostKeyCallback);
            client.ErrorOccurred += Client_ErrorOccurred;

            await client.ConnectAsync(ct);

            string termType = string.IsNullOrWhiteSpace(Host.TerminalType)
                ? _vault.GetSettings().DefaultTerminalType
                : Host.TerminalType.Trim();

            uint safeCols = Math.Max(columns, 20);
            uint safeRows = Math.Max(rows, 5);

            // Use the standard overload so the remote server applies default PTY line discipline
            // (ECHO, ICRNL, ONLCR, ISIG, etc.) rather than a sparse custom mode dictionary.
            ShellStream stream = client.CreateShellStream(
                termType,
                safeCols,
                safeRows,
                safeCols * 8,
                safeRows * 16,
                bufferSize: 16384);

            _client = client;
            _shellStream = stream;

            stream.DataReceived += Stream_DataReceived;
            stream.ErrorOccurred += Stream_ErrorOccurred;
            stream.Closed += Stream_Closed;

            StartAutoTunnels(client);
            SetState(SessionConnectionState.Connected);

            // Drain any initial banner/prompt bytes that arrived before DataReceived was subscribed.
            DrainStream(stream);

            if (Host.Id != Guid.Empty && _vault.GetHost(Host.Id) is not null)
            {
                await _vault.MarkHostConnectedAsync(Host.Id, ct);
            }

            if (!string.IsNullOrWhiteSpace(Host.StartupCommand))
            {
                await SendInputAsync(Host.StartupCommand.TrimEnd() + "\r", ct);
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            SetState(SessionConnectionState.Error);
            await DisconnectAsync(preserveErrorState: true);
            throw;
        }
    }

    private void Stream_DataReceived(object? sender, ShellDataEventArgs e)
    {
        if (sender is ShellStream stream)
        {
            DrainStream(stream);
        }
    }

    /// <summary>
    /// Drains all buffered incoming bytes from <see cref="ShellStream"/> using a persistent UTF-8 decoder
    /// so multi-byte characters split across SSH packets are reassembled without corruption.
    /// </summary>
    private void DrainStream(ShellStream stream)
    {
        byte[] buffer = new byte[8192];
        char[] chars = new char[8192];

        lock (_readLock)
        {
            try
            {
                while (stream.DataAvailable)
                {
                    int read = stream.Read(buffer, 0, buffer.Length);
                    if (read <= 0)
                    {
                        break;
                    }

                    int charCount = _utf8Decoder.GetChars(buffer, 0, read, chars, 0, flush: false);
                    if (charCount > 0)
                    {
                        OutputReceived?.Invoke(this, new string(chars, 0, charCount));
                    }
                }
            }
            catch (ObjectDisposedException)
            {
                // Expected during disconnect
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                OutputReceived?.Invoke(this, $"\r\n\x1b[31m[Stream read error: {ex.Message}]\x1b[0m\r\n");
            }
        }
    }

    private void Stream_ErrorOccurred(object? sender, ExceptionEventArgs e)
    {
        LastError = e.Exception.Message;
        OutputReceived?.Invoke(this, $"\r\n\x1b[31m[Shell error: {e.Exception.Message}]\x1b[0m\r\n");
        SetState(SessionConnectionState.Error);
    }

    private void Stream_Closed(object? sender, EventArgs e)
    {
        if (State == SessionConnectionState.Connected)
        {
            OutputReceived?.Invoke(this, "\r\n\x1b[33m[Session closed by remote host]\x1b[0m\r\n");
            SetState(SessionConnectionState.Disconnected);
        }
    }

    private void Client_ErrorOccurred(object? sender, ExceptionEventArgs e)
    {
        LastError = e.Exception.Message;
        OutputReceived?.Invoke(this, $"\r\n\x1b[31m[SSH Error: {e.Exception.Message}]\x1b[0m\r\n");
        SetState(SessionConnectionState.Error);
    }

    private void StartAutoTunnels(SshClient client)
    {
        if (Host.Id == Guid.Empty)
        {
            return;
        }

        IReadOnlyList<TunnelProfile> autoTunnels = _vault
            .GetTunnelsForHost(Host.Id)
            .Where(t => t.AutoStartWithHost)
            .ToList();

        foreach (TunnelProfile profile in autoTunnels)
        {
            try
            {
                ForwardedPort port = TunnelManagerService.BuildForwardedPort(profile);
                client.AddForwardedPort(port);
                port.Start();
                _attachedPorts.Add(port);
                StatusMessage?.Invoke(this, $"Auto-started tunnel '{profile.Name}' ({profile.RouteSummary})");
            }
            catch (Exception ex)
            {
                StatusMessage?.Invoke(this, $"Failed to auto-start tunnel '{profile.Name}': {ex.Message}");
            }
        }
    }

    /// <summary>Sends UTF-8 encoded user keystrokes or pasted text to the remote PTY shell.</summary>
    public async Task SendInputAsync(string data, CancellationToken ct = default)
    {
        if (_shellStream is null || _client?.IsConnected != true || string.IsNullOrEmpty(data))
        {
            return;
        }

        byte[] bytes = Encoding.UTF8.GetBytes(data);
        await _writeLock.WaitAsync(ct);
        try
        {
            if (_shellStream is not null && _client?.IsConnected == true)
            {
                await _shellStream.WriteAsync(bytes, 0, bytes.Length, ct);
                await _shellStream.FlushAsync(ct);
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>Notifies the remote PTY of updated terminal grid dimensions (SSH <c>window-change</c> request).</summary>
    public void Resize(uint columns, uint rows)
    {
        if (_shellStream is null || _client?.IsConnected != true || columns == 0 || rows == 0)
        {
            return;
        }

        try
        {
            _shellStream.ChangeWindowSize(columns, rows, columns * 8, rows * 16);
        }
        catch
        {
            // Ignore transient resize errors while disconnecting
        }
    }

    /// <summary>Stops any attached tunnels and tears down the active shell stream and SSH connection.</summary>
    public Task DisconnectAsync(bool preserveErrorState = false)
    {
        foreach (ForwardedPort port in _attachedPorts)
        {
            try
            {
                if (port.IsStarted) port.Stop();
                port.Dispose();
            }
            catch
            {
                // Ignore
            }
        }
        _attachedPorts.Clear();

        if (_shellStream is not null)
        {
            try
            {
                _shellStream.DataReceived -= Stream_DataReceived;
                _shellStream.ErrorOccurred -= Stream_ErrorOccurred;
                _shellStream.Closed -= Stream_Closed;
                _shellStream.Dispose();
            }
            catch
            {
                // Ignore
            }

            _shellStream = null;
        }

        if (_client is not null)
        {
            try
            {
                _client.ErrorOccurred -= Client_ErrorOccurred;
                if (_client.IsConnected)
                {
                    _client.Disconnect();
                }

                _client.Dispose();
            }
            catch
            {
                // Ignore
            }

            _client = null;
        }

        if (!preserveErrorState)
        {
            SetState(SessionConnectionState.Disconnected);
        }

        return Task.CompletedTask;
    }

    private void SetState(SessionConnectionState state)
    {
        State = state;
        StateChanged?.Invoke(this, state);
    }

    public async ValueTask DisposeAsync()
    {
        await DisconnectAsync();
        _writeLock.Dispose();
    }
}
