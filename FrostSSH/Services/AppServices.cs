using FrostSSH.Core.Models;
using FrostSSH.Core.Services;

namespace FrostSSH.Services;

/// <summary>
/// Central application service container and cross-page navigation coordinator.
/// </summary>
public sealed class AppServices
{
    /// <summary>Singleton instance shared across all WinUI 3 pages and controls.</summary>
    public static AppServices Instance { get; } = new();

    /// <summary>DPAPI-encrypted vault for hosts, passwords, SSH keys, tunnels, known hosts, and settings.</summary>
    public VaultService Vault { get; }
    /// <summary>OpenSSH v1 key pair generator and private key validator/importer.</summary>
    public SshKeyGeneratorService KeyGenerator { get; }
    /// <summary>Factory building SSH.NET connection info and TOFU host-key verification callbacks.</summary>
    public SshConnectionFactory ConnectionFactory { get; }
    /// <summary>Manager for standalone SSH port-forwarding tunnels.</summary>
    public TunnelManagerService TunnelManager { get; }

    /// <summary>Reference to the active <see cref="MainWindow"/> used for WinRT picker HWND initialization and XamlRoot fallback.</summary>
    public MainWindow? MainWindow { get; set; }

    /// <summary>Raised when a page requests opening a new terminal tab for a host.</summary>
    public event EventHandler<HostProfile>? OpenTerminalRequested;
    /// <summary>Raised when a page requests switching to the SCP pane and connecting to a host.</summary>
    public event EventHandler<(HostProfile Host, RuntimeCredentials? Credentials)>? OpenScpRequested;
    /// <summary>Raised whenever the number of open terminal tabs changes so the navigation badge updates.</summary>
    public event EventHandler<int>? ActiveTerminalCountChanged;
    /// <summary>Raised when the user changes the application theme in Settings.</summary>
    public event EventHandler<string>? AppThemeChanged;

    private AppServices()
    {
        Vault = new VaultService();
        KeyGenerator = new SshKeyGeneratorService();
        ConnectionFactory = new SshConnectionFactory(Vault);
        TunnelManager = new TunnelManagerService(Vault, ConnectionFactory);
    }

    public void RequestOpenTerminal(HostProfile host) =>
        OpenTerminalRequested?.Invoke(this, host);

    public void RequestOpenScp(HostProfile host, RuntimeCredentials? credentials = null) =>
        OpenScpRequested?.Invoke(this, (host, credentials));

    public void NotifyTerminalCountChanged(int count) =>
        ActiveTerminalCountChanged?.Invoke(this, count);

    public void NotifyAppThemeChanged(string themeName) =>
        AppThemeChanged?.Invoke(this, themeName);
}

