using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using FrostSSH.Pages;
using FrostSSH.Services;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace FrostSSH;

/// <summary>
/// Primary application window hosting the Mica title bar, <see cref="NavigationView"/> shell,
/// live session/tunnel badges, and graceful shutdown cleanup.
/// </summary>
public sealed partial class MainWindow : Window
{
    private TerminalPage? _terminalPage;
    private ScpPage? _scpPage;

    public MainWindow()
    {
        InitializeComponent();

        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
        if (File.Exists(iconPath))
        {
            AppWindow.SetIcon(iconPath);
        }

        AppServices services = AppServices.Instance;
        services.MainWindow = this;
        services.OpenTerminalRequested += Services_OpenTerminalRequested;
        services.OpenScpRequested += Services_OpenScpRequested;
        services.ActiveTerminalCountChanged += Services_ActiveTerminalCountChanged;
        services.AppThemeChanged += Services_AppThemeChanged;
        services.TunnelManager.TunnelStatusChanged += TunnelManager_StatusChanged;

        ApplyAppTheme(services.Vault.GetSettings().AppTheme);

        Closed += MainWindow_Closed;
        if (NavFrame.CurrentSourcePageType != typeof(HostsPage))
        {
            NavFrame.Navigate(typeof(HostsPage));
        }
    }

    private void Services_OpenTerminalRequested(object? sender, HostProfile host)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            NavView.SelectedItem = TerminalNavItem;
            if (NavFrame.CurrentSourcePageType != typeof(TerminalPage))
            {
                NavFrame.Navigate(typeof(TerminalPage));
            }

            _terminalPage = NavFrame.Content as TerminalPage;
            _terminalPage?.OpenSession(host);
        });
    }

    private void Services_OpenScpRequested(object? sender, (HostProfile Host, RuntimeCredentials? Credentials) request)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            NavView.SelectedItem = ScpNavItem;
            if (NavFrame.CurrentSourcePageType != typeof(ScpPage))
            {
                NavFrame.Navigate(typeof(ScpPage));
            }

            _scpPage = NavFrame.Content as ScpPage;
            _scpPage?.ConnectToHost(request.Host, request.Credentials);
        });
    }

    private void Services_ActiveTerminalCountChanged(object? sender, int count)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            TerminalCountBadge.Value = count;
            TerminalCountBadge.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
        });
    }

    private void TunnelManager_StatusChanged(object? sender, TunnelStatusSnapshot e)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            int count = AppServices.Instance.TunnelManager.ActiveCount;
            TunnelCountBadge.Value = count;
            TunnelCountBadge.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
        });
    }

    private void Services_AppThemeChanged(object? sender, string themeName)
    {
        DispatcherQueue.TryEnqueue(() => ApplyAppTheme(themeName));
    }

    private void ApplyAppTheme(string themeName)
    {
        RootGrid.RequestedTheme = themeName switch
        {
            "Dark" => ElementTheme.Dark,
            "Light" => ElementTheme.Light,
            _ => ElementTheme.Default
        };
    }

    private void TitleBar_PaneToggleRequested(TitleBar sender, object args)
    {
        NavView.IsPaneOpen = !NavView.IsPaneOpen;
    }

    private void TitleBar_BackRequested(TitleBar sender, object args)
    {
        if (NavFrame.CanGoBack)
        {
            NavFrame.GoBack();
        }
    }

    // SelectionChanged can fire during InitializeComponent before NavFrame is wired; ignore until ready.
    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (NavFrame is null)
        {
            return;
        }

        if (args.IsSettingsSelected)
        {
            NavFrame.Navigate(typeof(SettingsPage));
            return;
        }

        if (args.SelectedItem is NavigationViewItem item)
        {
            Type? target = item.Tag switch
            {
                "hosts" => typeof(HostsPage),
                "terminal" => typeof(TerminalPage),
                "scp" => typeof(ScpPage),
                "tunnels" => typeof(TunnelsPage),
                "secrets" => typeof(SecretsPage),
                "about" => typeof(AboutPage),
                _ => null
            };

            if (target is not null && NavFrame.CurrentSourcePageType != target)
            {
                NavFrame.Navigate(target);
                if (target == typeof(TerminalPage))
                {
                    _terminalPage = NavFrame.Content as TerminalPage;
                }
                else if (target == typeof(ScpPage))
                {
                    _scpPage = NavFrame.Content as ScpPage;
                }
            }
        }
    }

    private async void MainWindow_Closed(object sender, WindowEventArgs args)
    {
        AppServices services = AppServices.Instance;
        services.OpenTerminalRequested -= Services_OpenTerminalRequested;
        services.OpenScpRequested -= Services_OpenScpRequested;
        services.ActiveTerminalCountChanged -= Services_ActiveTerminalCountChanged;
        services.AppThemeChanged -= Services_AppThemeChanged;
        services.TunnelManager.TunnelStatusChanged -= TunnelManager_StatusChanged;

        if (_terminalPage is not null)
        {
            await _terminalPage.CloseAllSessionsAsync();
        }

        if (_scpPage is not null)
        {
            await _scpPage.CleanupAsync();
        }

        await services.TunnelManager.DisposeAsync();
    }
}
