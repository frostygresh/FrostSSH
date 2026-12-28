using FrostSSH.Core.Models;
using FrostSSH.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace FrostSSH.Pages;

/// <summary>
/// Application preferences page configuring terminal emulation defaults, visual themes, fonts,
/// default SCP transfer engine/local folder, host key verification, and pinned known hosts.
/// </summary>
public sealed partial class SettingsPage : Page
{
    private bool _loading = true;

    public SettingsPage()
    {
        InitializeComponent();

        DefaultTermCombo.ItemsSource = TerminalTypeCatalog.CommonTypes
            .Select(t => $"{t.TermName} — {t.Description}")
            .ToList();
        TerminalThemeCombo.ItemsSource = TerminalTypeCatalog.TerminalThemes;
        FontFamilyCombo.ItemsSource = TerminalTypeCatalog.MonospaceFonts;

        Loaded += (_, _) => LoadFromVault();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        LoadFromVault();
    }

    private void LoadFromVault()
    {
        _loading = true;
        try
        {
            AppSettings s = AppServices.Instance.Vault.GetSettings();

            int termIdx = -1;
            for (int i = 0; i < TerminalTypeCatalog.CommonTypes.Count; i++)
            {
                if (string.Equals(TerminalTypeCatalog.CommonTypes[i].TermName, s.DefaultTerminalType, StringComparison.OrdinalIgnoreCase))
                {
                    termIdx = i;
                    break;
                }
            }
            DefaultTermCombo.SelectedIndex = termIdx >= 0 ? termIdx : 0;

            TerminalThemeCombo.SelectedItem = TerminalTypeCatalog.TerminalThemes.Contains(s.TerminalTheme)
                ? s.TerminalTheme
                : TerminalTypeCatalog.TerminalThemes[0];

            FontFamilyCombo.SelectedItem = TerminalTypeCatalog.MonospaceFonts.Contains(s.FontFamily)
                ? s.FontFamily
                : TerminalTypeCatalog.MonospaceFonts[0];

            FontSizeBox.Value = s.FontSize;
            CursorStyleCombo.SelectedIndex = (int)s.CursorStyle;
            ScrollbackBox.Value = s.ScrollbackLines;
            CursorBlinkToggle.IsOn = s.CursorBlink;
            DefaultTransferCombo.SelectedIndex = s.DefaultTransferProtocol == TransferProtocol.Scp ? 0 : 1;
            DefaultLocalScpBox.PlaceholderText = $"Default: {Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)}";
            DefaultLocalScpBox.Text = s.DefaultLocalScpDirectory ?? string.Empty;
            KeepAliveBox.Value = s.DefaultKeepAliveSeconds;
            StrictHostKeyToggle.IsOn = s.StrictHostKeyChecking;

            AppThemeCombo.SelectedIndex = s.AppTheme switch
            {
                "Dark" => 1,
                "Light" => 2,
                _ => 0
            };

            RefreshKnownHosts();
        }
        finally
        {
            _loading = false;
        }
    }

    private void RefreshKnownHosts()
    {
        IReadOnlyList<KnownHostEntry> known = AppServices.Instance.Vault.GetKnownHosts();
        KnownHostsListView.ItemsSource = known;
        EmptyKnownHostsText.Visibility = known.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async Task SaveSettingsAsync()
    {
        if (_loading) return;

        string termName = DefaultTermCombo.SelectedIndex >= 0 && DefaultTermCombo.SelectedIndex < TerminalTypeCatalog.CommonTypes.Count
            ? TerminalTypeCatalog.CommonTypes[DefaultTermCombo.SelectedIndex].TermName
            : "xterm-256color";

        string theme = TerminalThemeCombo.SelectedItem?.ToString() ?? "Frost Dark";
        string font = FontFamilyCombo.SelectedItem?.ToString() ?? "Cascadia Mono";
        int fontSize = double.IsNaN(FontSizeBox.Value) ? 14 : (int)FontSizeBox.Value;
        TerminalCursorStyle cursorStyle = (TerminalCursorStyle)Math.Clamp(CursorStyleCombo.SelectedIndex, 0, 2);
        int scrollback = double.IsNaN(ScrollbackBox.Value) ? 5000 : (int)ScrollbackBox.Value;
        bool blink = CursorBlinkToggle.IsOn;
        TransferProtocol proto = DefaultTransferCombo.SelectedIndex == 0 ? TransferProtocol.Scp : TransferProtocol.Sftp;
        string? defaultLocalScp = string.IsNullOrWhiteSpace(DefaultLocalScpBox.Text)
            ? null
            : DefaultLocalScpBox.Text.Trim();
        int keepAlive = double.IsNaN(KeepAliveBox.Value) ? 30 : (int)KeepAliveBox.Value;
        bool strict = StrictHostKeyToggle.IsOn;
        string appTheme = AppThemeCombo.SelectedIndex switch
        {
            1 => "Dark",
            2 => "Light",
            _ => "System"
        };

        await AppServices.Instance.Vault.UpdateSettingsAsync(s =>
        {
            s.DefaultTerminalType = termName;
            s.TerminalTheme = theme;
            s.FontFamily = font;
            s.FontSize = fontSize;
            s.CursorStyle = cursorStyle;
            s.ScrollbackLines = scrollback;
            s.CursorBlink = blink;
            s.DefaultTransferProtocol = proto;
            s.DefaultLocalScpDirectory = defaultLocalScp;
            s.DefaultKeepAliveSeconds = keepAlive;
            s.StrictHostKeyChecking = strict;
            s.AppTheme = appTheme;
        });

        AppServices.Instance.NotifyAppThemeChanged(appTheme);
    }

    private async void SettingsControl_Changed(object sender, SelectionChangedEventArgs e) => await SaveSettingsAsync();
    private async void SettingsToggle_Changed(object sender, RoutedEventArgs e) => await SaveSettingsAsync();
    private async void FontSizeBox_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) => await SaveSettingsAsync();
    private async void ScrollbackBox_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) => await SaveSettingsAsync();
    private async void KeepAliveBox_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) => await SaveSettingsAsync();
    private async void DefaultLocalScpBox_LostFocus(object sender, RoutedEventArgs e) => await SaveSettingsAsync();

    private async void BrowseDefaultLocalScp_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        if (AppServices.Instance.MainWindow is not null)
        {
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(AppServices.Instance.MainWindow));
        }

        StorageFolder? folder = await picker.PickSingleFolderAsync();
        if (folder is not null)
        {
            DefaultLocalScpBox.Text = folder.Path;
            await SaveSettingsAsync();
        }
    }

    private async void ResetDefaultLocalScp_Click(object sender, RoutedEventArgs e)
    {
        DefaultLocalScpBox.Text = string.Empty;
        await SaveSettingsAsync();
    }

    private async void RemoveKnownHost_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string hostKey })
        {
            await AppServices.Instance.Vault.RemoveKnownHostAsync(hostKey);
            RefreshKnownHosts();
        }
    }

    private async void ClearKnownHosts_Click(object sender, RoutedEventArgs e)
    {
        if (await DialogHelper.ConfirmAsync(XamlRoot, "Clear Known Hosts", "Remove all saved SSH host key fingerprints?", "Clear All"))
        {
            await AppServices.Instance.Vault.ClearKnownHostsAsync();
            RefreshKnownHosts();
        }
    }
}
