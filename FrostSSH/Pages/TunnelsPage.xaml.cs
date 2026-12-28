using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using FrostSSH.Services;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Windows.UI;

namespace FrostSSH.Pages;

/// <summary>
/// Optional SSH port-forwarding management page for creating, starting, stopping, and logging
/// Local (<c>-L</c>), Remote (<c>-R</c>), and Dynamic SOCKS5 (<c>-D</c>) tunnels.
/// </summary>
public sealed partial class TunnelsPage : Page
{
    /// <summary>Display projection combining a saved <see cref="TunnelProfile"/> with live runtime state.</summary>
    public sealed class TunnelListItem
    {
        public Guid Id { get; init; }
        public required string Name { get; init; }
        public required string TypeLabel { get; init; }
        public required string RouteSummary { get; init; }
        public required string HostDisplay { get; init; }
        public required string StatusText { get; init; }
        public required SolidColorBrush StatusBrush { get; init; }
        public required string ActionLabel { get; init; }
        public Visibility AutoStartVisibility { get; init; }
    }

    public TunnelsPage()
    {
        InitializeComponent();
        Loaded += TunnelsPage_Loaded;
        Unloaded += TunnelsPage_Unloaded;
    }

    private void TunnelsPage_Loaded(object sender, RoutedEventArgs e)
    {
        var tm = AppServices.Instance.TunnelManager;
        tm.TunnelStatusChanged += TunnelManager_StatusChanged;
        tm.LogEntryAdded += TunnelManager_LogEntryAdded;
        RefreshTunnels();
    }

    private void TunnelsPage_Unloaded(object sender, RoutedEventArgs e)
    {
        var tm = AppServices.Instance.TunnelManager;
        tm.TunnelStatusChanged -= TunnelManager_StatusChanged;
        tm.LogEntryAdded -= TunnelManager_LogEntryAdded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        RefreshTunnels();
    }

    private void TunnelManager_StatusChanged(object? sender, TunnelStatusSnapshot e)
    {
        DispatcherQueue.TryEnqueue(RefreshTunnels);
    }

    private void TunnelManager_LogEntryAdded(object? sender, string line)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            TunnelLogBox.Text = string.IsNullOrEmpty(TunnelLogBox.Text)
                ? line
                : TunnelLogBox.Text + Environment.NewLine + line;
        });
    }

    private void RefreshTunnels()
    {
        var vault = AppServices.Instance.Vault;
        var tm = AppServices.Instance.TunnelManager;
        IReadOnlyList<TunnelProfile> tunnels = vault.GetTunnels();
        IReadOnlyList<HostProfile> hosts = vault.GetHosts();

        List<TunnelListItem> items = tunnels.Select(t =>
        {
            TunnelStatusSnapshot status = tm.GetStatus(t.Id);
            HostProfile? host = hosts.FirstOrDefault(h => h.Id == t.HostProfileId);

            SolidColorBrush brush = status.State switch
            {
                TunnelRunState.Running => new SolidColorBrush(Color.FromArgb(255, 63, 185, 80)),
                TunnelRunState.Starting => new SolidColorBrush(Colors.Orange),
                TunnelRunState.Error => new SolidColorBrush(Color.FromArgb(255, 248, 81, 73)),
                _ => new SolidColorBrush(Colors.Gray)
            };

            string statusText = status.State switch
            {
                TunnelRunState.Running => "Running",
                TunnelRunState.Starting => "Starting...",
                TunnelRunState.Error => $"Error: {status.Message}",
                _ => "Stopped"
            };

            string typeLabel = t.Type switch
            {
                TunnelType.Local => "Local (-L)",
                TunnelType.Remote => "Remote (-R)",
                TunnelType.Dynamic => "SOCKS5 (-D)",
                _ => t.Type.ToString()
            };

            return new TunnelListItem
            {
                Id = t.Id,
                Name = t.Name,
                TypeLabel = typeLabel,
                RouteSummary = t.RouteSummary,
                HostDisplay = host is not null ? $"via {host.Name} ({host.EndpointDisplay})" : "via (missing host)",
                StatusText = statusText,
                StatusBrush = brush,
                ActionLabel = status.State == TunnelRunState.Running ? "Stop" : "Start",
                AutoStartVisibility = t.AutoStartWithHost ? Visibility.Visible : Visibility.Collapsed
            };
        }).ToList();

        TunnelsListView.ItemsSource = items;
        EmptyStatePanel.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        StopAllButton.IsEnabled = tm.ActiveCount > 0;
    }

    private async void ToggleTunnel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: Guid id }) return;

        var vault = AppServices.Instance.Vault;
        var tm = AppServices.Instance.TunnelManager;
        TunnelProfile? tunnel = vault.GetTunnels().FirstOrDefault(t => t.Id == id);
        if (tunnel is null) return;

        if (tm.GetStatus(id).State == TunnelRunState.Running)
        {
            await tm.StopTunnelAsync(id);
            RefreshTunnels();
            return;
        }

        HostProfile? host = vault.GetHost(tunnel.HostProfileId);
        if (host is null)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "SSH Tunnel", "The associated SSH host could not be found.");
            return;
        }

        try
        {
            var factory = AppServices.Instance.ConnectionFactory;
            bool needsPass = factory.NeedsRuntimePassword(host);
            bool needsKeyPass = factory.NeedsRuntimeKeyPassphrase(host);
            RuntimeCredentials? creds = null;

            if (needsPass || needsKeyPass)
            {
                creds = await DialogHelper.PromptRuntimeCredentialsAsync(XamlRoot, host, needsPass, needsKeyPass);
                if (creds is null) return;
            }

            HostKeyApprovalCallback hostKeyCb = DialogHelper.CreateHostKeyCallback(DispatcherQueue, () => XamlRoot);
            await tm.StartTunnelAsync(tunnel, creds, hostKeyCb);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Tunnel Failed to Start", ex.Message);
        }

        RefreshTunnels();
    }

    private void CopyEndpoint_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            TunnelProfile? tunnel = AppServices.Instance.Vault.GetTunnels().FirstOrDefault(t => t.Id == id);
            if (tunnel is not null)
            {
                DialogHelper.CopyToClipboard($"{tunnel.LocalBindAddress}:{tunnel.LocalPort}");
            }
        }
    }

    private async void StopAll_Click(object sender, RoutedEventArgs e)
    {
        await AppServices.Instance.TunnelManager.StopAllAsync();
        RefreshTunnels();
    }

    private async void AddTunnel_Click(object sender, RoutedEventArgs e) =>
        await ShowTunnelDialogAsync(existing: null);

    private async void EditTunnel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            TunnelProfile? tunnel = AppServices.Instance.Vault.GetTunnels().FirstOrDefault(t => t.Id == id);
            if (tunnel is not null)
            {
                await ShowTunnelDialogAsync(tunnel);
            }
        }
    }

    private async void DeleteTunnel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            TunnelProfile? tunnel = AppServices.Instance.Vault.GetTunnels().FirstOrDefault(t => t.Id == id);
            if (tunnel is null) return;

            if (await DialogHelper.ConfirmAsync(XamlRoot, "Delete Tunnel", $"Stop and delete tunnel '{tunnel.Name}'?", "Delete"))
            {
                await AppServices.Instance.TunnelManager.StopTunnelAsync(id);
                await AppServices.Instance.Vault.DeleteTunnelAsync(id);
                RefreshTunnels();
            }
        }
    }

    private async Task ShowTunnelDialogAsync(TunnelProfile? existing)
    {
        var vault = AppServices.Instance.Vault;
        IReadOnlyList<HostProfile> hosts = vault.GetHosts();
        if (hosts.Count == 0)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "No Saved Hosts", "Create at least one saved SSH host on the Hosts page before adding a tunnel.");
            return;
        }

        var nameBox = new TextBox { Header = "Tunnel Name", PlaceholderText = "e.g. Postgres DB Tunnel", Text = existing?.Name ?? string.Empty };
        var hostCombo = new ComboBox
        {
            Header = "SSH Jump / Target Host",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            DisplayMemberPath = "Name",
            ItemsSource = hosts,
            SelectedItem = existing is not null
                ? hosts.FirstOrDefault(h => h.Id == existing.HostProfileId) ?? hosts[0]
                : hosts[0]
        };

        var typeCombo = new ComboBox
        {
            Header = "Forwarding Type",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[]
            {
                "Local Port Forward (-L) — Access remote service locally",
                "Remote Port Forward (-R) — Expose local service remotely",
                "Dynamic SOCKS5 Proxy (-D) — Local SOCKS proxy through SSH"
            },
            SelectedIndex = (existing?.Type ?? TunnelType.Local) switch
            {
                TunnelType.Local => 0,
                TunnelType.Remote => 1,
                _ => 2
            }
        };

        var localBindBox = new TextBox { Header = "Local Bind Address", Text = existing?.LocalBindAddress ?? "127.0.0.1" };
        var localPortBox = new NumberBox { Header = "Local Port", Value = existing?.LocalPort ?? 8080, Minimum = 1, Maximum = 65535, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };

        var remoteHostBox = new TextBox { Header = "Remote Destination Host / Bind", Text = existing?.RemoteHost ?? "127.0.0.1" };
        var remotePortBox = new NumberBox { Header = "Remote Port", Value = existing?.RemotePort ?? 80, Minimum = 1, Maximum = 65535, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };

        var remoteRow = new Grid { ColumnSpacing = 10 };
        remoteRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        remoteRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) });
        Grid.SetColumn(remoteHostBox, 0);
        Grid.SetColumn(remotePortBox, 1);
        remoteRow.Children.Add(remoteHostBox);
        remoteRow.Children.Add(remotePortBox);

        var localRow = new Grid { ColumnSpacing = 10 };
        localRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        localRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) });
        Grid.SetColumn(localBindBox, 0);
        Grid.SetColumn(localPortBox, 1);
        localRow.Children.Add(localBindBox);
        localRow.Children.Add(localPortBox);

        void UpdateRemoteVisibility()
        {
            remoteRow.Visibility = typeCombo.SelectedIndex == 2 ? Visibility.Collapsed : Visibility.Visible;
        }
        typeCombo.SelectionChanged += (_, _) => UpdateRemoteVisibility();
        UpdateRemoteVisibility();

        var autoStartCheck = new CheckBox
        {
            Content = "Auto-start this tunnel whenever opening a terminal session to the host",
            IsChecked = existing?.AutoStartWithHost ?? false
        };

        var panel = new StackPanel { Spacing = 10, MinWidth = 430 };
        panel.Children.Add(nameBox);
        panel.Children.Add(hostCombo);
        panel.Children.Add(typeCombo);
        panel.Children.Add(localRow);
        panel.Children.Add(remoteRow);
        panel.Children.Add(autoStartCheck);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = existing is null ? "New SSH Tunnel" : $"Edit Tunnel — {existing.Name}",
            Content = panel,
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        if (hostCombo.SelectedItem is not HostProfile pickedHost) return;

        TunnelType tunnelType = typeCombo.SelectedIndex switch
        {
            0 => TunnelType.Local,
            1 => TunnelType.Remote,
            _ => TunnelType.Dynamic
        };

        var profile = existing ?? new TunnelProfile();
        profile.Name = string.IsNullOrWhiteSpace(nameBox.Text) ? $"{tunnelType} Tunnel" : nameBox.Text.Trim();
        profile.HostProfileId = pickedHost.Id;
        profile.Type = tunnelType;
        profile.LocalBindAddress = string.IsNullOrWhiteSpace(localBindBox.Text) ? "127.0.0.1" : localBindBox.Text.Trim();
        profile.LocalPort = double.IsNaN(localPortBox.Value) ? 8080 : (int)localPortBox.Value;
        profile.RemoteHost = string.IsNullOrWhiteSpace(remoteHostBox.Text) ? "127.0.0.1" : remoteHostBox.Text.Trim();
        profile.RemotePort = double.IsNaN(remotePortBox.Value) ? 80 : (int)remotePortBox.Value;
        profile.AutoStartWithHost = autoStartCheck.IsChecked == true;

        await vault.SaveTunnelAsync(profile);
        RefreshTunnels();
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e) => TunnelLogBox.Text = string.Empty;
}

