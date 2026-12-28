using FrostSSH.Controls;
using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using FrostSSH.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace FrostSSH.Pages;

/// <summary>
/// Multi-tabbed SSH terminal workspace (<see cref="NavigationCacheMode.Required"/> keeps live tabs connected
/// while navigating to other FrostSSH views).
/// </summary>
public sealed partial class TerminalPage : Page
{
    public TerminalPage()
    {
        InitializeComponent();
        UpdateEmptyState();
    }

    /// <summary>Creates and activates a new <see cref="SshTerminalControl"/> tab for <paramref name="host"/>.</summary>
    public void OpenSession(HostProfile host, RuntimeCredentials? runtimeCreds = null)
    {
        var terminalControl = new SshTerminalControl(host, runtimeCreds);

        var tab = new TabViewItem
        {
            Header = string.IsNullOrWhiteSpace(host.Name) ? host.Hostname : host.Name,
            IconSource = new FontIconSource { Glyph = "\uE756" },
            Content = terminalControl,
            Tag = terminalControl
        };

        SessionsTabView.TabItems.Add(tab);
        SessionsTabView.SelectedItem = tab;
        UpdateEmptyState();
    }

    private async void SessionsTabView_TabCloseRequested(TabView sender, TabViewTabCloseRequestedEventArgs args)
    {
        if (args.Tab.Tag is SshTerminalControl ctrl)
        {
            await ctrl.CloseSessionAsync();
        }

        sender.TabItems.Remove(args.Tab);
        UpdateEmptyState();
    }

    private void SessionsTabView_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SessionsTabView.SelectedItem is TabViewItem { Tag: SshTerminalControl ctrl })
        {
            ctrl.FocusTerminal();
        }
    }

    private async void SessionsTabView_AddTabButtonClick(TabView sender, object args)
    {
        await ShowQuickSessionDialogAsync();
    }

    private async void QuickNewSession_Click(object sender, RoutedEventArgs e)
    {
        await ShowQuickSessionDialogAsync();
    }

    private async Task ShowQuickSessionDialogAsync()
    {
        var vault = AppServices.Instance.Vault;
        IReadOnlyList<HostProfile> savedHosts = vault.GetHosts();

        var hostPicker = new ComboBox
        {
            Header = "Select Saved Host (or leave blank for custom)",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            PlaceholderText = "Choose a saved host...",
            DisplayMemberPath = "Name",
            ItemsSource = savedHosts
        };

        var hostBox = new TextBox { Header = "Hostname / IP", PlaceholderText = "server.example.com" };
        var portBox = new NumberBox { Header = "Port", Value = 22, Minimum = 1, Maximum = 65535, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var userBox = new TextBox { Header = "Username", PlaceholderText = "root", Text = "root" };
        var termBox = new ComboBox
        {
            Header = "Terminal Type (TERM)",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            IsEditable = true,
            ItemsSource = TerminalTypeCatalog.CommonTypes.Select(t => t.TermName).ToList(),
            Text = vault.GetSettings().DefaultTerminalType
        };

        hostPicker.SelectionChanged += (_, _) =>
        {
            if (hostPicker.SelectedItem is HostProfile selected)
            {
                hostBox.Text = selected.Hostname;
                portBox.Value = selected.Port;
                userBox.Text = selected.Username;
                termBox.Text = selected.TerminalType;
            }
        };

        var panel = new StackPanel { Spacing = 10, MinWidth = 380 };
        if (savedHosts.Count > 0)
        {
            panel.Children.Add(hostPicker);
        }
        panel.Children.Add(hostBox);
        panel.Children.Add(portBox);
        panel.Children.Add(userBox);
        panel.Children.Add(termBox);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "New SSH Terminal Session",
            Content = panel,
            PrimaryButtonText = "Connect",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        if (hostPicker.SelectedItem is HostProfile picked &&
            string.Equals(picked.Hostname, hostBox.Text.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            OpenSession(picked);
            return;
        }

        if (string.IsNullOrWhiteSpace(hostBox.Text))
        {
            return;
        }

        var adHoc = new HostProfile
        {
            Id = Guid.Empty,
            Name = hostBox.Text.Trim(),
            Hostname = hostBox.Text.Trim(),
            Port = double.IsNaN(portBox.Value) ? 22 : (int)portBox.Value,
            Username = string.IsNullOrWhiteSpace(userBox.Text) ? "root" : userBox.Text.Trim(),
            AuthMethod = AuthMethodType.Interactive,
            TerminalType = string.IsNullOrWhiteSpace(termBox.Text) ? "xterm-256color" : termBox.Text.Trim(),
            KeepAliveSeconds = vault.GetSettings().DefaultKeepAliveSeconds
        };

        OpenSession(adHoc);
    }

    /// <summary>Gracefully disconnects and disposes all open terminal tabs during window shutdown.</summary>
    public async Task CloseAllSessionsAsync()
    {
        foreach (object item in SessionsTabView.TabItems.ToList())
        {
            if (item is TabViewItem { Tag: SshTerminalControl ctrl })
            {
                await ctrl.CloseSessionAsync();
            }
        }

        SessionsTabView.TabItems.Clear();
        UpdateEmptyState();
    }

    private void UpdateEmptyState()
    {
        int count = SessionsTabView.TabItems.Count;
        EmptyStatePanel.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
        AppServices.Instance.NotifyTerminalCountChanged(count);
    }
}

