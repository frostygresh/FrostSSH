using FrostSSH.Core.Models;
using FrostSSH.Core.Services;

namespace FrostSSH.Services;

/// <summary>
/// Central application service container and cross-page navigation coordinator.
/// </summary>
public sealed class AppServices
{
    public static AppServices Instance { get; } = new();

    public VaultService Vault { get; }
    public SshKeyGeneratorService KeyGenerator { get; }
    public SshConnectionFactory ConnectionFactory { get; }
    public TunnelManagerService TunnelManager { get; }

    public MainWindow? MainWindow { get; set; }

    public event EventHandler<HostProfile>? OpenTerminalRequested;
    public event EventHandler<(HostProfile Host, RuntimeCredentials? Credentials)>? OpenScpRequested;
    public event EventHandler<int>? ActiveTerminalCountChanged;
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

