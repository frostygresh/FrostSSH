using FrostSSH.Core.Models;
using FrostSSH.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;

namespace FrostSSH.Pages;

/// <summary>
/// Landing page offering Quick Connect, searchable saved SSH hosts, CRUD editing,
/// and toggleable List, Compact List, and Tile display modes.
/// </summary>
public sealed partial class HostsPage : Page
{
    /// <summary>Display projection bound to List, Compact, and Tile templates.</summary>
    public sealed class HostListItem
    {
        public Guid Id { get; init; }
        public required string Name { get; init; }
        public required string Group { get; init; }
        public required string Endpoint { get; init; }
        public required string TerminalType { get; init; }
        public required string AuthSummary { get; init; }
        public required string TunnelSummary { get; init; }
    }

    private string _searchQuery = string.Empty;
    private HostsViewMode _viewMode = HostsViewMode.List;

    public HostsPage()
    {
        InitializeComponent();
        AppSettings settings = AppServices.Instance.Vault.GetSettings();
        QuickTermBox.ItemsSource = TerminalTypeCatalog.CommonTypes.Select(t => t.TermName).ToList();
        QuickTermBox.SelectedItem = settings.DefaultTerminalType;
        if (QuickTermBox.SelectedIndex < 0) QuickTermBox.SelectedIndex = 0;

        _viewMode = settings.HostsViewMode;
        ApplyViewMode(_viewMode);

        Loaded += (_, _) => RefreshHosts();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        RefreshHosts();
    }

    private void RefreshHosts()
    {
        var vault = AppServices.Instance.Vault;
        IReadOnlyList<HostProfile> hosts = vault.GetHosts();
        IReadOnlyList<StoredCredential> creds = vault.GetCredentials();
        IReadOnlyList<StoredSshKey> keys = vault.GetSshKeys();

        IEnumerable<HostProfile> filtered = hosts;
        if (!string.IsNullOrWhiteSpace(_searchQuery))
        {
            string q = _searchQuery.Trim();
            filtered = hosts.Where(h =>
                h.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                h.Hostname.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                h.Username.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                h.Group.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        List<HostListItem> items = filtered.Select(h =>
        {
            string auth = h.AuthMethod switch
            {
                AuthMethodType.PrivateKey => h.SshKeyId.HasValue
                    ? $"Key: {keys.FirstOrDefault(k => k.Id == h.SshKeyId.Value)?.Name ?? "(missing)"}"
                    : "Key (unset)",
                AuthMethodType.Password => h.CredentialId.HasValue
                    ? $"Password: {creds.FirstOrDefault(c => c.Id == h.CredentialId.Value)?.Name ?? "(missing)"}"
                    : "Password (prompt)",
                _ => "Interactive prompt"
            };

            int tunnelCount = vault.GetTunnelsForHost(h.Id).Count;
            string tunnelText = tunnelCount == 0
                ? string.Empty
                : tunnelCount == 1 ? "• 1 tunnel" : $"• {tunnelCount} tunnels";

            return new HostListItem
            {
                Id = h.Id,
                Name = h.Name,
                Group = string.IsNullOrWhiteSpace(h.Group) ? "Default" : h.Group,
                Endpoint = h.EndpointDisplay,
                TerminalType = string.IsNullOrWhiteSpace(h.TerminalType) ? "xterm-256color" : h.TerminalType,
                AuthSummary = auth,
                TunnelSummary = tunnelText
            };
        }).ToList();

        HostsListView.ItemsSource = items;
        CompactHostsListView.ItemsSource = items;
        HostsTileView.ItemsSource = items;
        HostCountText.Text = items.Count == 1 ? "1 host" : $"{items.Count} hosts";
        EmptyStatePanel.Visibility = hosts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ApplyViewMode(_viewMode);
    }

    /// <summary>Switches active host list presentation and persists the preference to app settings.</summary>
    private void ApplyViewMode(HostsViewMode mode)
    {
        _viewMode = mode;
        ListViewToggle.IsChecked = mode == HostsViewMode.List;
        CompactViewToggle.IsChecked = mode == HostsViewMode.Compact;
        TileViewToggle.IsChecked = mode == HostsViewMode.Tiles;

        bool hasHosts = EmptyStatePanel.Visibility != Visibility.Visible;
        HostsListView.Visibility = hasHosts && mode == HostsViewMode.List ? Visibility.Visible : Visibility.Collapsed;
        CompactHostsListView.Visibility = hasHosts && mode == HostsViewMode.Compact ? Visibility.Visible : Visibility.Collapsed;
        HostsTileView.Visibility = hasHosts && mode == HostsViewMode.Tiles ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void ViewModeToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is ToggleButton { Tag: string tag } &&
            Enum.TryParse<HostsViewMode>(tag, out HostsViewMode selected))
        {
            ApplyViewMode(selected);
            await AppServices.Instance.Vault.UpdateSettingsAsync(s => s.HostsViewMode = selected);
        }
    }

    private void SearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        _searchQuery = sender.Text;
        RefreshHosts();
    }

    private async void QuickConnect_Click(object sender, RoutedEventArgs e)
    {
        string hostname = QuickHostBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(hostname))
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Quick Connect", "Please enter a hostname or IP address.");
            return;
        }

        string username = string.IsNullOrWhiteSpace(QuickUserBox.Text) ? "root" : QuickUserBox.Text.Trim();
        int port = double.IsNaN(QuickPortBox.Value) ? 22 : (int)QuickPortBox.Value;
        string term = QuickTermBox.SelectedItem?.ToString() ?? "xterm-256color";

        var adHoc = new HostProfile
        {
            Id = Guid.Empty,
            Name = hostname,
            Hostname = hostname,
            Port = port,
            Username = username,
            AuthMethod = AuthMethodType.Interactive,
            TerminalType = term,
            KeepAliveSeconds = AppServices.Instance.Vault.GetSettings().DefaultKeepAliveSeconds
        };

        AppServices.Instance.RequestOpenTerminal(adHoc);
    }

    private void ConnectHost_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            HostProfile? host = AppServices.Instance.Vault.GetHost(id);
            if (host is not null)
            {
                AppServices.Instance.RequestOpenTerminal(host);
            }
        }
    }

    private void OpenScpHost_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            HostProfile? host = AppServices.Instance.Vault.GetHost(id);
            if (host is not null)
            {
                AppServices.Instance.RequestOpenScp(host);
            }
        }
    }

    private void HostsListView_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if ((e.OriginalSource as FrameworkElement)?.DataContext is HostListItem item)
        {
            HostProfile? host = AppServices.Instance.Vault.GetHost(item.Id);
            if (host is not null)
            {
                AppServices.Instance.RequestOpenTerminal(host);
            }
        }
    }

    private async void AddHost_Click(object sender, RoutedEventArgs e)
    {
        await ShowHostEditorDialogAsync(existing: null);
    }

    private async void EditHost_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            HostProfile? host = AppServices.Instance.Vault.GetHost(id);
            if (host is not null)
            {
                await ShowHostEditorDialogAsync(host);
            }
        }
    }

    private async void DeleteHost_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            HostProfile? host = AppServices.Instance.Vault.GetHost(id);
            if (host is null) return;

            bool confirmed = await DialogHelper.ConfirmAsync(
                XamlRoot,
                "Delete Host",
                $"Delete '{host.Name}' ({host.EndpointDisplay}) and any associated tunnel definitions?",
                "Delete");

            if (confirmed)
            {
                await AppServices.Instance.Vault.DeleteHostAsync(id);
                RefreshHosts();
            }
        }
    }

    private async Task ShowHostEditorDialogAsync(HostProfile? existing)
    {
        var vault = AppServices.Instance.Vault;
        IReadOnlyList<StoredCredential> creds = vault.GetCredentials();
        IReadOnlyList<StoredSshKey> keys = vault.GetSshKeys();
        AppSettings settings = vault.GetSettings();

        var nameBox = new TextBox { Header = "Display Name", PlaceholderText = "Production Web 01", Text = existing?.Name ?? string.Empty };
        var groupBox = new TextBox { Header = "Group / Tag", PlaceholderText = "Default", Text = existing?.Group ?? "Default" };
        var hostBox = new TextBox { Header = "Hostname / IP", PlaceholderText = "10.0.0.25 or server.domain.com", Text = existing?.Hostname ?? string.Empty };
        var portBox = new NumberBox { Header = "Port", Value = existing?.Port ?? 22, Minimum = 1, Maximum = 65535, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var userBox = new TextBox { Header = "Username", PlaceholderText = "ubuntu", Text = existing?.Username ?? "root" };

        var authCombo = new ComboBox
        {
            Header = "Authentication Method",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[] { "Stored Password (Vault)", "Stored SSH Key (Vault)", "Prompt Password on Connect" },
            SelectedIndex = (existing?.AuthMethod ?? AuthMethodType.Password) switch
            {
                AuthMethodType.Password => 0,
                AuthMethodType.PrivateKey => 1,
                _ => 2
            }
        };

        var credCombo = new ComboBox
        {
            Header = "Stored Password Credential",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            PlaceholderText = creds.Count == 0 ? "No passwords in vault yet (add in Secrets & Keys)" : "Select stored password",
            DisplayMemberPath = "Name",
            ItemsSource = creds
        };
        if (existing?.CredentialId is Guid cid)
        {
            credCombo.SelectedItem = creds.FirstOrDefault(c => c.Id == cid);
        }

        var keyCombo = new ComboBox
        {
            Header = "Stored SSH Key",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            PlaceholderText = keys.Count == 0 ? "No SSH keys in vault yet (generate/import in Secrets & Keys)" : "Select SSH key",
            DisplayMemberPath = "Name",
            ItemsSource = keys
        };
        if (existing?.SshKeyId is Guid kid)
        {
            keyCombo.SelectedItem = keys.FirstOrDefault(k => k.Id == kid);
        }

        void UpdateAuthVisibility()
        {
            credCombo.Visibility = authCombo.SelectedIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            keyCombo.Visibility = authCombo.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
        }
        authCombo.SelectionChanged += (_, _) => UpdateAuthVisibility();
        UpdateAuthVisibility();

        var termCombo = new ComboBox
        {
            Header = "Terminal Type (TERM)",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            IsEditable = true,
            ItemsSource = TerminalTypeCatalog.CommonTypes.Select(t => t.TermName).ToList(),
            Text = existing?.TerminalType ?? settings.DefaultTerminalType
        };

        var transferCombo = new ComboBox
        {
            Header = "Preferred File Transfer Engine",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[] { "SCP", "SFTP" },
            SelectedIndex = (existing?.PreferredTransferProtocol ?? settings.DefaultTransferProtocol) == TransferProtocol.Scp ? 0 : 1
        };

        var keepAliveBox = new NumberBox
        {
            Header = "Keep-Alive Interval (seconds, 0 = off)",
            Value = existing?.KeepAliveSeconds ?? settings.DefaultKeepAliveSeconds,
            Minimum = 0,
            Maximum = 600,
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact
        };

        var startupBox = new TextBox
        {
            Header = "Optional Startup Command",
            PlaceholderText = "e.g. tmux attach || tmux",
            Text = existing?.StartupCommand ?? string.Empty
        };

        var notesBox = new TextBox
        {
            Header = "Notes",
            PlaceholderText = "Optional notes",
            AcceptsReturn = true,
            Height = 64,
            Text = existing?.Notes ?? string.Empty
        };

        var rowHostPort = new Grid { ColumnSpacing = 10 };
        rowHostPort.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        rowHostPort.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) });
        Grid.SetColumn(hostBox, 0);
        Grid.SetColumn(portBox, 1);
        rowHostPort.Children.Add(hostBox);
        rowHostPort.Children.Add(portBox);

        var rowNameGroup = new Grid { ColumnSpacing = 10 };
        rowNameGroup.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        rowNameGroup.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetColumn(nameBox, 0);
        Grid.SetColumn(groupBox, 1);
        rowNameGroup.Children.Add(nameBox);
        rowNameGroup.Children.Add(groupBox);

        var rowTermTransfer = new Grid { ColumnSpacing = 10 };
        rowTermTransfer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        rowTermTransfer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetColumn(termCombo, 0);
        Grid.SetColumn(transferCombo, 1);
        rowTermTransfer.Children.Add(termCombo);
        rowTermTransfer.Children.Add(transferCombo);

        var stack = new StackPanel { Spacing = 10, MinWidth = 440 };
        stack.Children.Add(rowNameGroup);
        stack.Children.Add(rowHostPort);
        stack.Children.Add(userBox);
        stack.Children.Add(authCombo);
        stack.Children.Add(credCombo);
        stack.Children.Add(keyCombo);
        stack.Children.Add(rowTermTransfer);
        stack.Children.Add(keepAliveBox);
        stack.Children.Add(startupBox);
        stack.Children.Add(notesBox);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = existing is null ? "New SSH Host" : $"Edit Host — {existing.Name}",
            Content = new ScrollViewer { Content = stack, MaxHeight = 520, Padding = new Thickness(0, 0, 12, 0) },
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(hostBox.Text))
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Validation Error", "Hostname is required.");
            return;
        }

        AuthMethodType authMethod = authCombo.SelectedIndex switch
        {
            0 => AuthMethodType.Password,
            1 => AuthMethodType.PrivateKey,
            _ => AuthMethodType.Interactive
        };

        var profile = existing ?? new HostProfile();
        profile.Name = string.IsNullOrWhiteSpace(nameBox.Text) ? hostBox.Text.Trim() : nameBox.Text.Trim();
        profile.Group = string.IsNullOrWhiteSpace(groupBox.Text) ? "Default" : groupBox.Text.Trim();
        profile.Hostname = hostBox.Text.Trim();
        profile.Port = double.IsNaN(portBox.Value) ? 22 : (int)portBox.Value;
        profile.Username = string.IsNullOrWhiteSpace(userBox.Text) ? "root" : userBox.Text.Trim();
        profile.AuthMethod = authMethod;
        profile.CredentialId = authMethod == AuthMethodType.Password ? (credCombo.SelectedItem as StoredCredential)?.Id : null;
        profile.SshKeyId = authMethod == AuthMethodType.PrivateKey ? (keyCombo.SelectedItem as StoredSshKey)?.Id : null;
        profile.TerminalType = string.IsNullOrWhiteSpace(termCombo.Text) ? "xterm-256color" : termCombo.Text.Trim();
        profile.PreferredTransferProtocol = transferCombo.SelectedIndex == 0 ? TransferProtocol.Scp : TransferProtocol.Sftp;
        profile.KeepAliveSeconds = double.IsNaN(keepAliveBox.Value) ? 30 : (int)keepAliveBox.Value;
        profile.StartupCommand = string.IsNullOrWhiteSpace(startupBox.Text) ? null : startupBox.Text.Trim();
        profile.Notes = notesBox.Text;

        await vault.SaveHostAsync(profile);
        RefreshHosts();
    }
}

