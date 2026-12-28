using System.Collections.Concurrent;
using System.Net;
using FrostSSH.Core.Models;
using Renci.SshNet;

namespace FrostSSH.Core.Services;

/// <summary>Runtime lifecycle state of a managed SSH tunnel.</summary>
public enum TunnelRunState
{
    Stopped,
    Starting,
    Running,
    Error
}

/// <summary>Point-in-time status snapshot broadcast when a tunnel changes state.</summary>
public sealed record TunnelStatusSnapshot(
    Guid TunnelId,
    TunnelRunState State,
    string? Message);

/// <summary>
/// Manages optional standalone SSH tunnels (Local -L, Remote -R, Dynamic SOCKS5 -D).
/// </summary>
public sealed class TunnelManagerService : IAsyncDisposable
{
    private sealed class ActiveTunnelHandle
    {
        public required SshClient Client { get; init; }
        public required ForwardedPort Port { get; init; }
        public required TunnelProfile Profile { get; init; }
    }

    private readonly VaultService _vault;
    private readonly SshConnectionFactory _factory;
    private readonly ConcurrentDictionary<Guid, ActiveTunnelHandle> _active = new();
    private readonly ConcurrentDictionary<Guid, TunnelStatusSnapshot> _statuses = new();

    public event EventHandler<TunnelStatusSnapshot>? TunnelStatusChanged;
    public event EventHandler<string>? LogEntryAdded;

    public TunnelManagerService(VaultService vault, SshConnectionFactory factory)
    {
        _vault = vault;
        _factory = factory;
    }

    public TunnelStatusSnapshot GetStatus(Guid tunnelId)
    {
        if (_statuses.TryGetValue(tunnelId, out TunnelStatusSnapshot? snap))
        {
            return snap;
        }

        return new TunnelStatusSnapshot(tunnelId, TunnelRunState.Stopped, null);
    }

    public int ActiveCount => _active.Count;

    /// <summary>Starts a standalone SSH connection and activates the specified port-forwarding tunnel.</summary>
    public async Task StartTunnelAsync(
        TunnelProfile profile,
        RuntimeCredentials? runtimeCreds = null,
        HostKeyApprovalCallback? hostKeyCallback = null,
        CancellationToken ct = default)
    {
        if (_active.ContainsKey(profile.Id))
        {
            return;
        }

        HostProfile host = _vault.GetHost(profile.HostProfileId)
            ?? throw new InvalidOperationException("The SSH host associated with this tunnel no longer exists.");

        UpdateStatus(profile.Id, TunnelRunState.Starting, $"Connecting to {host.EndpointDisplay}...");
        Log($"Starting tunnel '{profile.Name}' ({profile.RouteSummary}) via {host.Name}...");

        SshClient? client = null;
        ForwardedPort? port = null;
        try
        {
            ConnectionInfo connInfo = _factory.CreateConnectionInfo(host, runtimeCreds);
            client = new SshClient(connInfo);
            if (host.KeepAliveSeconds > 0)
            {
                client.KeepAliveInterval = TimeSpan.FromSeconds(host.KeepAliveSeconds);
            }

            _factory.AttachHostKeyVerification(client, host, hostKeyCallback);
            client.ErrorOccurred += (_, e) =>
            {
                Log($"[Error] Tunnel '{profile.Name}' SSH connection error: {e.Exception.Message}");
                UpdateStatus(profile.Id, TunnelRunState.Error, e.Exception.Message);
            };

            await client.ConnectAsync(ct);

            port = BuildForwardedPort(profile);
            port.Exception += (_, e) =>
            {
                Log($"[Warning] Tunnel '{profile.Name}' forwarding error: {e.Exception.Message}");
            };
            port.RequestReceived += (_, e) =>
            {
                Log($"[{profile.Name}] Forwarded request from {e.OriginatorHost}:{e.OriginatorPort}");
            };

            client.AddForwardedPort(port);
            port.Start();

            _active[profile.Id] = new ActiveTunnelHandle
            {
                Client = client,
                Port = port,
                Profile = profile
            };

            UpdateStatus(profile.Id, TunnelRunState.Running, profile.RouteSummary);
            Log($"Tunnel '{profile.Name}' is active: {profile.RouteSummary}");
        }
        catch (Exception ex)
        {
            try { port?.Stop(); } catch { }
            try { port?.Dispose(); } catch { }
            try { client?.Disconnect(); } catch { }
            try { client?.Dispose(); } catch { }

            UpdateStatus(profile.Id, TunnelRunState.Error, ex.Message);
            Log($"[Error] Failed to start tunnel '{profile.Name}': {ex.Message}");
            throw;
        }
    }

    /// <summary>Stops an active tunnel and disposes its dedicated SSH client.</summary>
    public Task StopTunnelAsync(Guid tunnelId)
    {
        if (_active.TryRemove(tunnelId, out ActiveTunnelHandle? handle))
        {
            try
            {
                if (handle.Port.IsStarted)
                {
                    handle.Port.Stop();
                }

                handle.Port.Dispose();
            }
            catch
            {
                // Ignore cleanup errors
            }

            try
            {
                if (handle.Client.IsConnected)
                {
                    handle.Client.Disconnect();
                }

                handle.Client.Dispose();
            }
            catch
            {
                // Ignore cleanup errors
            }

            Log($"Stopped tunnel '{handle.Profile.Name}'.");
        }

        UpdateStatus(tunnelId, TunnelRunState.Stopped, null);
        return Task.CompletedTask;
    }

    /// <summary>Stops all currently running standalone tunnels.</summary>
    public async Task StopAllAsync()
    {
        foreach (Guid id in _active.Keys.ToList())
        {
            await StopTunnelAsync(id);
        }
    }

    /// <summary>
    /// Instantiates the SSH.NET <see cref="ForwardedPort"/> (<c>Local</c>, <c>Remote</c>, or <c>Dynamic</c>)
    /// corresponding to <paramref name="profile"/>.
    /// </summary>
    public static ForwardedPort BuildForwardedPort(TunnelProfile profile)
    {
        string localBind = string.IsNullOrWhiteSpace(profile.LocalBindAddress)
            ? "127.0.0.1"
            : profile.LocalBindAddress.Trim();

        string remoteHost = string.IsNullOrWhiteSpace(profile.RemoteHost)
            ? "127.0.0.1"
            : profile.RemoteHost.Trim();

        return profile.Type switch
        {
            TunnelType.Local => new ForwardedPortLocal(
                localBind,
                (uint)profile.LocalPort,
                remoteHost,
                (uint)profile.RemotePort),

            TunnelType.Remote => BuildRemotePort(remoteHost, (uint)profile.RemotePort, localBind, (uint)profile.LocalPort),

            TunnelType.Dynamic => new ForwardedPortDynamic(
                localBind,
                (uint)profile.LocalPort),

            _ => throw new ArgumentOutOfRangeException(nameof(profile.Type))
        };
    }

    // ForwardedPortRemote(string, ...) performs DNS resolution that rejects wildcard "0.0.0.0",
    // so parse literal IP addresses and use the IPAddress overload instead.
    private static ForwardedPortRemote BuildRemotePort(
        string remoteBindHost,
        uint remoteBindPort,
        string localTargetHost,
        uint localTargetPort)
    {
        if (remoteBindHost is "*" or "")
        {
            remoteBindHost = "0.0.0.0";
        }

        if (IPAddress.TryParse(remoteBindHost, out IPAddress? remoteIp))
        {
            if (IPAddress.TryParse(localTargetHost, out IPAddress? localIp))
            {
                return new ForwardedPortRemote(remoteIp, remoteBindPort, localIp, localTargetPort);
            }

            return new ForwardedPortRemote(remoteIp, remoteBindPort, IPAddress.Loopback, localTargetPort);
        }

        return new ForwardedPortRemote(remoteBindHost, remoteBindPort, localTargetHost, localTargetPort);
    }

    private void UpdateStatus(Guid tunnelId, TunnelRunState state, string? message)
    {
        var snapshot = new TunnelStatusSnapshot(tunnelId, state, message);
        _statuses[tunnelId] = snapshot;
        TunnelStatusChanged?.Invoke(this, snapshot);
    }

    private void Log(string message)
    {
        string timestamped = $"[{DateTime.Now:HH:mm:ss}] {message}";
        LogEntryAdded?.Invoke(this, timestamped);
    }

    public async ValueTask DisposeAsync()
    {
        await StopAllAsync();
    }
}
