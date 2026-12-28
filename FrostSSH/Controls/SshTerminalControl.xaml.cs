using System.Text.Json;
using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using FrostSSH.Services;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.Web.WebView2.Core;
using Windows.UI;

namespace FrostSSH.Controls;

/// <summary>
/// UserControl hosting a single live SSH terminal tab backed by <see cref="WebView2"/> + offline <c>xterm.js</c>
/// and <see cref="SshTerminalSession"/>.
/// </summary>
public sealed partial class SshTerminalControl : UserControl
{
    private readonly HostProfile _host;
    private RuntimeCredentials? _runtimeCreds;
    private readonly SshTerminalSession _session;
    private bool _webViewReady;
    private uint _cols = 100;
    private uint _rows = 30;
    private bool _disposed;

    public HostProfile Host => _host;

    public event EventHandler<SessionConnectionState>? SessionStateChanged;

    public SshTerminalControl(HostProfile host, RuntimeCredentials? initialCreds = null)
    {
        InitializeComponent();
        _host = host;
        _runtimeCreds = initialCreds;

        var services = AppServices.Instance;
        _session = new SshTerminalSession(host, services.Vault, services.ConnectionFactory);
        _session.OutputReceived += Session_OutputReceived;
        _session.StateChanged += Session_StateChanged;
        _session.StatusMessage += Session_StatusMessage;

        EndpointText.Text = host.EndpointDisplay;
        TermBadge.Text = string.IsNullOrWhiteSpace(host.TerminalType)
            ? services.Vault.GetSettings().DefaultTerminalType
            : host.TerminalType;

        services.Vault.VaultChanged += Vault_VaultChanged;
        Loaded += SshTerminalControl_Loaded;
    }

    private async void SshTerminalControl_Loaded(object sender, RoutedEventArgs e)
    {
        if (_webViewReady || _disposed)
        {
            return;
        }

        try
        {
            await TerminalWebView.EnsureCoreWebView2Async();
            CoreWebView2 core = TerminalWebView.CoreWebView2;

            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.IsZoomControlEnabled = false;

            // Map a virtual HTTPS origin to the local Assets/Terminal folder so bundled xterm.js loads offline.
            string terminalFolder = Path.Combine(AppContext.BaseDirectory, "Assets", "Terminal");
            core.SetVirtualHostNameToFolderMapping(
                "frostssh.local",
                terminalFolder,
                CoreWebView2HostResourceAccessKind.Allow);

            core.WebMessageReceived += Core_WebMessageReceived;
            core.NavigationCompleted += (_, navArgs) =>
            {
                if (!navArgs.IsSuccess)
                {
                    UpdateStatusUi(SessionConnectionState.Error, $"Terminal UI failed to load ({navArgs.WebErrorStatus})");
                }
            };
            TerminalWebView.Source = new Uri("https://frostssh.local/terminal.html");
        }
        catch (Exception ex)
        {
            UpdateStatusUi(SessionConnectionState.Error, $"WebView2 init error: {ex.Message}");
        }
    }

    private async void Core_WebMessageReceived(CoreWebView2 sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(args.WebMessageAsJson);
            string? type = doc.RootElement.GetProperty("type").GetString();

            switch (type)
            {
                case "ready":
                    _cols = (uint)doc.RootElement.GetProperty("cols").GetInt32();
                    _rows = (uint)doc.RootElement.GetProperty("rows").GetInt32();
                    _webViewReady = true;
                    ApplyTerminalSettings();
                    await ConnectInternalAsync(_runtimeCreds);
                    break;

                case "input":
                    string? data = doc.RootElement.GetProperty("data").GetString();
                    if (!string.IsNullOrEmpty(data))
                    {
                        await _session.SendInputAsync(data);
                    }
                    break;

                case "resize":
                    _cols = (uint)doc.RootElement.GetProperty("cols").GetInt32();
                    _rows = (uint)doc.RootElement.GetProperty("rows").GetInt32();
                    _session.Resize(_cols, _rows);
                    break;

                case "copy":
                    string? text = doc.RootElement.GetProperty("text").GetString();
                    if (!string.IsNullOrEmpty(text))
                    {
                        DialogHelper.CopyToClipboard(text);
                    }
                    break;

                case "requestPaste":
                    string? clip = await DialogHelper.GetClipboardTextAsync();
                    if (!string.IsNullOrEmpty(clip))
                    {
                        await _session.SendInputAsync(clip);
                    }
                    break;
            }
        }
        catch
        {
            // Ignore malformed message events during teardown
        }
    }

    private async Task ConnectInternalAsync(RuntimeCredentials? runtimeCreds)
    {
        if (_disposed) return;

        var services = AppServices.Instance;
        RuntimeCredentials? creds = runtimeCreds;

        bool needsPassword = creds?.Password is null && services.ConnectionFactory.NeedsRuntimePassword(_host);
        bool needsPassphrase = creds?.KeyPassphrase is null && services.ConnectionFactory.NeedsRuntimeKeyPassphrase(_host);

        if ((needsPassword || needsPassphrase) && XamlRoot is not null)
        {
            creds = await DialogHelper.PromptRuntimeCredentialsAsync(XamlRoot, _host, needsPassword, needsPassphrase);
            if (creds is null)
            {
                WriteToTerminal("\x1b[33mConnection cancelled by user.\x1b[0m\r\n");
                UpdateStatusUi(SessionConnectionState.Disconnected, "Cancelled");
                return;
            }

            _runtimeCreds = creds;
        }

        WriteToTerminal($"\x1b[36mConnecting to {_host.EndpointDisplay} (TERM={TermBadge.Text})...\x1b[0m\r\n");

        try
        {
            HostKeyApprovalCallback hostKeyCallback = DialogHelper.CreateHostKeyCallback(DispatcherQueue, () => XamlRoot);
            await _session.ConnectAsync(_cols, _rows, creds, hostKeyCallback);
            PostJson(new { type = "fit" });
            FocusTerminal();

            int tunnelCount = _session.ActiveAttachedTunnelCount;
            if (tunnelCount > 0)
            {
                TunnelsBadge.Visibility = Visibility.Visible;
                TunnelsBadgeText.Text = tunnelCount == 1 ? "1 tunnel active" : $"{tunnelCount} tunnels active";
            }
        }
        catch (Exception ex)
        {
            WriteToTerminal($"\r\n\x1b[31mConnection failed: {ex.Message}\x1b[0m\r\n");
            UpdateStatusUi(SessionConnectionState.Error, ex.Message);
        }
    }

    private void ApplyTerminalSettings()
    {
        if (!_webViewReady) return;
        AppSettings s = AppServices.Instance.Vault.GetSettings();
        PostJson(new
        {
            type = "config",
            theme = s.TerminalTheme,
            fontFamily = s.FontFamily,
            fontSize = s.FontSize,
            cursorStyle = s.CursorStyle.ToString().ToLowerInvariant(),
            cursorBlink = s.CursorBlink,
            scrollback = s.ScrollbackLines
        });
    }

    private void Vault_VaultChanged(object? sender, EventArgs e)
    {
        DispatcherQueue.TryEnqueue(ApplyTerminalSettings);
    }

    private void Session_OutputReceived(object? sender, string text)
    {
        DispatcherQueue.TryEnqueue(() => WriteToTerminal(text));
    }

    private void Session_StatusMessage(object? sender, string message)
    {
        DispatcherQueue.TryEnqueue(() => WriteToTerminal($"\x1b[90m[{message}]\x1b[0m\r\n"));
    }

    private void Session_StateChanged(object? sender, SessionConnectionState state)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            UpdateStatusUi(state, _session.LastError);
            SessionStateChanged?.Invoke(this, state);
        });
    }

    private void UpdateStatusUi(SessionConnectionState state, string? detail = null)
    {
        switch (state)
        {
            case SessionConnectionState.Connecting:
                StatusDot.Fill = new SolidColorBrush(Colors.Orange);
                StatusText.Text = "Connecting...";
                break;
            case SessionConnectionState.Connected:
                StatusDot.Fill = new SolidColorBrush(Color.FromArgb(255, 63, 185, 80));
                StatusText.Text = "Connected";
                break;
            case SessionConnectionState.Error:
                StatusDot.Fill = new SolidColorBrush(Color.FromArgb(255, 248, 81, 73));
                StatusText.Text = string.IsNullOrWhiteSpace(detail) ? "Error" : $"Error: {detail}";
                break;
            default:
                StatusDot.Fill = new SolidColorBrush(Colors.Gray);
                StatusText.Text = "Disconnected";
                TunnelsBadge.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private void WriteToTerminal(string text)
    {
        if (!_webViewReady || _disposed) return;
        PostJson(new { type = "write", data = text });
    }

    private void PostJson(object payload)
    {
        if (_disposed || TerminalWebView.CoreWebView2 is null) return;
        try
        {
            string json = JsonSerializer.Serialize(payload);
            TerminalWebView.CoreWebView2.PostWebMessageAsJson(json);
        }
        catch
        {
            // Ignore during teardown
        }
    }

    /// <summary>
    /// Moves both WinUI XAML keyboard focus and internal <c>xterm.js</c> input focus to this terminal pane.
    /// </summary>
    public void FocusTerminal()
    {
        if (_disposed) return;
        TerminalWebView.Focus(FocusState.Programmatic);
        PostJson(new { type = "focus" });
    }

    private void OpenScp_Click(object sender, RoutedEventArgs e) =>
        AppServices.Instance.RequestOpenScp(_host, _runtimeCreds);

    private async void SendCtrlC_Click(object sender, RoutedEventArgs e)
    {
        await _session.SendInputAsync("\x03");
        FocusTerminal();
    }

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        PostJson(new { type = "clear" });
        FocusTerminal();
    }

    private void ZoomIn_Click(object sender, RoutedEventArgs e) =>
        PostJson(new { type = "zoom", delta = 1 });

    private void ZoomOut_Click(object sender, RoutedEventArgs e) =>
        PostJson(new { type = "zoom", delta = -1 });

    private async void Reconnect_Click(object sender, RoutedEventArgs e)
    {
        await ConnectInternalAsync(runtimeCreds: null);
    }

    /// <summary>Unsubscribes events and disconnects/disposes the underlying SSH session when the tab closes.</summary>
    public async Task CloseSessionAsync()
    {
        if (_disposed) return;
        _disposed = true;
        AppServices.Instance.Vault.VaultChanged -= Vault_VaultChanged;
        _session.OutputReceived -= Session_OutputReceived;
        _session.StateChanged -= Session_StateChanged;
        _session.StatusMessage -= Session_StatusMessage;
        await _session.DisposeAsync();
    }
}

