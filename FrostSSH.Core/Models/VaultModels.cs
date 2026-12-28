using System.Text.Json.Serialization;

namespace FrostSSH.Core.Models;

/// <summary>
/// Saved SSH server connection profile persisted inside the FrostSSH vault.
/// </summary>
public sealed class HostProfile
{
    /// <summary>Unique identifier for this host profile (<see cref="Guid.Empty"/> for ad-hoc Quick Connect sessions).</summary>
    public Guid Id { get; set; } = Guid.NewGuid();
    /// <summary>Friendly display name shown in the Hosts view and terminal tab headers.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Logical group or tag used for organizing and searching hosts.</summary>
    public string Group { get; set; } = "Default";
    /// <summary>Remote hostname or IP address.</summary>
    public string Hostname { get; set; } = string.Empty;
    /// <summary>SSH TCP port (defaults to 22).</summary>
    public int Port { get; set; } = 22;
    /// <summary>SSH login username.</summary>
    public string Username { get; set; } = "root";
    /// <summary>Authentication mechanism used when opening SSH/SCP/tunnel connections.</summary>
    public AuthMethodType AuthMethod { get; set; } = AuthMethodType.Password;
    /// <summary>Optional reference to a <see cref="StoredCredential"/> when <see cref="AuthMethod"/> is <see cref="AuthMethodType.Password"/>.</summary>
    public Guid? CredentialId { get; set; }
    /// <summary>Optional reference to a <see cref="StoredSshKey"/> when <see cref="AuthMethod"/> is <see cref="AuthMethodType.PrivateKey"/>.</summary>
    public Guid? SshKeyId { get; set; }
    /// <summary>PTY <c>TERM</c> type negotiated when creating a shell stream (e.g. <c>xterm-256color</c>, <c>vt100</c>).</summary>
    public string TerminalType { get; set; } = "xterm-256color";
    /// <summary>Keep-alive heartbeat interval in seconds (0 disables keep-alive).</summary>
    public int KeepAliveSeconds { get; set; } = 30;
    /// <summary>Preferred transfer protocol when launching SCP/SFTP for this host.</summary>
    public TransferProtocol PreferredTransferProtocol { get; set; } = TransferProtocol.Scp;
    /// <summary>Optional shell command sent automatically right after a terminal session connects.</summary>
    public string? StartupCommand { get; set; }
    /// <summary>Free-form operator notes.</summary>
    public string Notes { get; set; } = string.Empty;
    /// <summary>UTC timestamp when the profile was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>UTC timestamp of the most recent successful terminal connection.</summary>
    public DateTimeOffset? LastConnectedAt { get; set; }

    /// <summary>Formatted <c>user@host:port</c> string for UI display.</summary>
    [JsonIgnore]
    public string EndpointDisplay => $"{Username}@{Hostname}:{Port}";
}

/// <summary>
/// Reusable password credential entry whose password is encrypted with Windows DPAPI.
/// </summary>
public sealed class StoredCredential
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    /// <summary>Optional default username associated with this credential.</summary>
    public string Username { get; set; } = string.Empty;
    /// <summary>Base64-encoded DPAPI ciphertext of the password (never plaintext on disk).</summary>
    public string EncryptedPassword { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Stored SSH key pair whose private key (and optional passphrase) are encrypted with Windows DPAPI.
/// </summary>
public sealed class StoredSshKey
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    /// <summary>Human-readable algorithm name (e.g. <c>Ed25519</c>, <c>RSA 4096</c>, <c>ECDSA P-256</c>).</summary>
    public string AlgorithmDisplay { get; set; } = "Ed25519";
    /// <summary>OpenSSH <c>authorized_keys</c>-compatible public key line.</summary>
    public string PublicKeyOpenSsh { get; set; } = string.Empty;
    /// <summary>SHA-256 fingerprint of the public key wire blob (<c>SHA256:...</c>).</summary>
    public string FingerprintSha256 { get; set; } = string.Empty;
    public string Comment { get; set; } = string.Empty;
    /// <summary>Base64-encoded DPAPI ciphertext of the OpenSSH/PEM private key.</summary>
    public string EncryptedPrivateKey { get; set; } = string.Empty;
    /// <summary>Optional Base64-encoded DPAPI ciphertext of the key passphrase for automatic unlocking.</summary>
    public string? EncryptedPassphrase { get; set; }
    /// <summary>Indicates whether the underlying private key file itself is encrypted with a passphrase.</summary>
    public bool HasPassphrase { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Saved SSH port-forwarding tunnel definition linked to a <see cref="HostProfile"/>.
/// </summary>
public sealed class TunnelProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    /// <summary>Identifier of the SSH host through which this tunnel is established.</summary>
    public Guid HostProfileId { get; set; }
    public TunnelType Type { get; set; } = TunnelType.Local;
    /// <summary>Local interface address to bind (<c>-L</c>/<c>-D</c>) or forward to (<c>-R</c>).</summary>
    public string LocalBindAddress { get; set; } = "127.0.0.1";
    public int LocalPort { get; set; } = 8080;
    /// <summary>Remote target host (<c>-L</c>) or remote bind interface (<c>-R</c>). Unused for <see cref="TunnelType.Dynamic"/>.</summary>
    public string RemoteHost { get; set; } = "127.0.0.1";
    public int RemotePort { get; set; } = 80;
    /// <summary>When <see langword="true"/>, the tunnel automatically starts whenever a terminal session connects to its host.</summary>
    public bool AutoStartWithHost { get; set; }
    public string Notes { get; set; } = string.Empty;

    /// <summary>Compact route description displayed in the Tunnels list and status logs.</summary>
    [JsonIgnore]
    public string RouteSummary => Type switch
    {
        TunnelType.Local => $"L  {LocalBindAddress}:{LocalPort} → {RemoteHost}:{RemotePort}",
        TunnelType.Remote => $"R  {RemoteHost}:{RemotePort} → {LocalBindAddress}:{LocalPort}",
        TunnelType.Dynamic => $"D  SOCKS5 {LocalBindAddress}:{LocalPort}",
        _ => string.Empty
    };
}

/// <summary>
/// Pinned SSH server host key fingerprint used for Trust-On-First-Use (TOFU) verification.
/// </summary>
public sealed class KnownHostEntry
{
    /// <summary>Normalized <c>hostname:port</c> lookup key.</summary>
    public string HostKey { get; set; } = string.Empty;
    /// <summary>Host key algorithm reported by the server (e.g. <c>ssh-ed25519</c>).</summary>
    public string Algorithm { get; set; } = string.Empty;
    /// <summary>Pinned SHA-256 fingerprint (<c>SHA256:...</c>).</summary>
    public string FingerprintSha256 { get; set; } = string.Empty;
    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// User-configurable terminal, transfer, security, and UI preferences.
/// </summary>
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
    /// <summary>Optional default local folder opened in the SCP pane; <see langword="null"/>/blank uses the user's home folder.</summary>
    public string? DefaultLocalScpDirectory { get; set; }
    public int DefaultKeepAliveSeconds { get; set; } = 30;
    /// <summary>When <see langword="true"/>, prompts before trusting previously unseen host keys.</summary>
    public bool StrictHostKeyChecking { get; set; } = true;
    /// <summary>Application theme (<c>System</c>, <c>Dark</c>, or <c>Light</c>).</summary>
    public string AppTheme { get; set; } = "System";
    /// <summary>Selected display mode on the Hosts page (List, Compact, or Tiles).</summary>
    public HostsViewMode HostsViewMode { get; set; } = HostsViewMode.List;
}

/// <summary>
/// Root JSON document serialized to <c>vault.json</c>.
/// </summary>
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
