using System.Text.Json.Serialization;

namespace FrostSSH.Core.Models;

public sealed class HostProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Group { get; set; } = "Default";
    public string Hostname { get; set; } = string.Empty;
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "root";
    public AuthMethodType AuthMethod { get; set; } = AuthMethodType.Password;
    public Guid? CredentialId { get; set; }
    public Guid? SshKeyId { get; set; }
    public string TerminalType { get; set; } = "xterm-256color";
    public int KeepAliveSeconds { get; set; } = 30;
    public TransferProtocol PreferredTransferProtocol { get; set; } = TransferProtocol.Scp;
    public string? StartupCommand { get; set; }
    public string Notes { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastConnectedAt { get; set; }

    [JsonIgnore]
    public string EndpointDisplay => $"{Username}@{Hostname}:{Port}";
}

public sealed class StoredCredential
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string EncryptedPassword { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class StoredSshKey
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string AlgorithmDisplay { get; set; } = "Ed25519";
    public string PublicKeyOpenSsh { get; set; } = string.Empty;
    public string FingerprintSha256 { get; set; } = string.Empty;
    public string Comment { get; set; } = string.Empty;
    public string EncryptedPrivateKey { get; set; } = string.Empty;
    public string? EncryptedPassphrase { get; set; }
    public bool HasPassphrase { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class TunnelProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public Guid HostProfileId { get; set; }
    public TunnelType Type { get; set; } = TunnelType.Local;
    public string LocalBindAddress { get; set; } = "127.0.0.1";
    public int LocalPort { get; set; } = 8080;
    public string RemoteHost { get; set; } = "127.0.0.1";
    public int RemotePort { get; set; } = 80;
    public bool AutoStartWithHost { get; set; }
    public string Notes { get; set; } = string.Empty;

    [JsonIgnore]
    public string RouteSummary => Type switch
    {
        TunnelType.Local => $"L  {LocalBindAddress}:{LocalPort} → {RemoteHost}:{RemotePort}",
        TunnelType.Remote => $"R  {RemoteHost}:{RemotePort} → {LocalBindAddress}:{LocalPort}",
        TunnelType.Dynamic => $"D  SOCKS5 {LocalBindAddress}:{LocalPort}",
        _ => string.Empty
    };
}

public sealed class KnownHostEntry
{
    public string HostKey { get; set; } = string.Empty;
    public string Algorithm { get; set; } = string.Empty;
    public string FingerprintSha256 { get; set; } = string.Empty;
    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AppSettings
{
    public string DefaultTerminalType { get; set; } = "xterm-256color";
    public string TerminalTheme { get; set; } = "Frost Dark";
    public string FontFamily { get; set; } = "Cascadia Mono";
    public int FontSize { get; set; } = 14;
    public TerminalCursorStyle CursorStyle { get; set; } = TerminalCursorStyle.Block;
    public bool CursorBlink { get; set; } = true;
    public int ScrollbackLines { get; set; } = 5000;
    public TransferProtocol DefaultTransferProtocol { get; set; } = TransferProtocol.Scp;
    public string? DefaultLocalScpDirectory { get; set; }
    public int DefaultKeepAliveSeconds { get; set; } = 30;
    public bool StrictHostKeyChecking { get; set; } = true;
    public string AppTheme { get; set; } = "System";
    public HostsViewMode HostsViewMode { get; set; } = HostsViewMode.List;
}

public sealed class VaultData
{
    public int SchemaVersion { get; set; } = 1;
    public List<HostProfile> Hosts { get; set; } = [];
    public List<StoredCredential> Credentials { get; set; } = [];
    public List<StoredSshKey> SshKeys { get; set; } = [];
    public List<TunnelProfile> Tunnels { get; set; } = [];
    public List<KnownHostEntry> KnownHosts { get; set; } = [];
    public AppSettings Settings { get; set; } = new();
}

