using System.Diagnostics;
using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using FrostSSH.Services;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.System;
using Windows.UI;

namespace FrostSSH.Pages;

/// <summary>
/// Dual-pane local/remote SCP &amp; SFTP file transfer page supporting drag-and-drop transfers,
/// recursive folder transfers, right-click context menus, and configurable default local folder.
/// </summary>
public sealed partial class ScpPage : Page
{
    /// <summary>Display row representing a local file or directory.</summary>
    public sealed class LocalFileItem
    {
        public required string Name { get; init; }
        public required string FullPath { get; init; }
        public bool IsDirectory { get; init; }
        public string IconGlyph => IsDirectory ? "\uE8B7" : "\uE8A5";
        public required string SizeDisplay { get; init; }
    }

    /// <summary>Display row wrapping a <see cref="RemoteFileEntry"/> for the remote pane.</summary>
    public sealed class RemoteFileItem
    {
        public required RemoteFileEntry Entry { get; init; }
        public string Name => Entry.Name;
        public string Permissions => Entry.Permissions;
        public string IconGlyph => Entry.IsDirectory ? "\uE8B7" : "\uE8A5";
        public string SizeDisplay => Entry.IsDirectory ? "Folder" : DialogHelper.FormatFileSize(Entry.SizeBytes);
    }

    private readonly ScpTransferService _scpService;
    private string _localDir;
    private string _appliedDefaultLocalDir;
    private string _remoteDir = "/";
    private bool _busy;
    private (HostProfile Host, RuntimeCredentials? Credentials)? _pendingConnect;
    private List<LocalFileItem> _draggedLocalItems = [];
    private List<RemoteFileItem> _draggedRemoteItems = [];

    private const string DragSourceKey = "FrostSshDragSource";

    public ScpPage()
    {
        InitializeComponent();
        _scpService = new ScpTransferService(AppServices.Instance.ConnectionFactory);
        _appliedDefaultLocalDir = ResolveDefaultLocalDirectory();
        _localDir = _appliedDefaultLocalDir;

        LoadDrives();
        LoadLocalDirectory(_localDir);
        Loaded += ScpPage_Loaded;
    }

    private static string ResolveDefaultLocalDirectory() =>
        ScpTransferService.ResolveDefaultLocalDirectory(AppServices.Instance.Vault.GetSettings().DefaultLocalScpDirectory);

    private async void ScpPage_Loaded(object sender, RoutedEventArgs e)
    {
        RefreshHostSelector();
        SyncDefaultLocalDirectoryIfUnchanged();
        if (_pendingConnect is { } pending)
        {
            _pendingConnect = null;
            await ConnectHostNowAsync(pending.Host, pending.Credentials);
        }
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        RefreshHostSelector();
        SyncDefaultLocalDirectoryIfUnchanged();
    }

    private void SyncDefaultLocalDirectoryIfUnchanged()
    {
        string currentDefault = ResolveDefaultLocalDirectory();
        if (!string.Equals(currentDefault, _appliedDefaultLocalDir, StringComparison.OrdinalIgnoreCase))
        {
            bool stillAtPreviousDefault = string.Equals(_localDir, _appliedDefaultLocalDir, StringComparison.OrdinalIgnoreCase);
            _appliedDefaultLocalDir = currentDefault;
            if (stillAtPreviousDefault)
            {
                LoadLocalDirectory(currentDefault);
            }
        }
    }

    /// <summary>
    /// Connects the SCP pane to <paramref name="host"/>, deferring until <see cref="FrameworkElement.Loaded"/>
    /// if the page is not yet in the visual tree so <see cref="UIElement.XamlRoot"/> is guaranteed non-null for dialogs.
    /// </summary>
    public async void ConnectToHost(HostProfile host, RuntimeCredentials? runtimeCreds = null)
    {
        if (!IsLoaded || XamlRoot is null)
        {
            _pendingConnect = (host, runtimeCreds);
            return;
        }

        await ConnectHostNowAsync(host, runtimeCreds);
    }

    private async Task ConnectHostNowAsync(HostProfile host, RuntimeCredentials? runtimeCreds)
    {
        RefreshHostSelector();
        if (HostSelector.ItemsSource is IReadOnlyList<HostProfile> hosts)
        {
            HostProfile? match = hosts.FirstOrDefault(h => h.Id == host.Id);
            if (match is not null)
            {
                HostSelector.SelectedItem = match;
            }
        }

        ProtocolSelector.SelectedIndex = host.PreferredTransferProtocol == TransferProtocol.Scp ? 0 : 1;
        await ConnectInternalAsync(host, runtimeCreds);
    }

    private void RefreshHostSelector()
    {
        Guid? prevId = (HostSelector.SelectedItem as HostProfile)?.Id;
        IReadOnlyList<HostProfile> hosts = AppServices.Instance.Vault.GetHosts();
        HostSelector.ItemsSource = hosts;
        if (prevId.HasValue)
        {
            HostSelector.SelectedItem = hosts.FirstOrDefault(h => h.Id == prevId.Value);
        }
        else if (hosts.Count > 0 && HostSelector.SelectedItem is null)
        {
            HostSelector.SelectedIndex = 0;
        }
    }

    private void LoadDrives()
    {
        List<string> drives = DriveInfo.GetDrives()
            .Where(d => d.IsReady)
            .Select(d => d.Name)
            .ToList();
        DriveSelector.ItemsSource = drives;
        string? root = Path.GetPathRoot(_localDir);
        if (root is not null && drives.Contains(root))
        {
            DriveSelector.SelectedItem = root;
        }
    }

    private void LoadLocalDirectory(string path)
    {
        try
        {
            if (!Directory.Exists(path))
            {
                return;
            }

            _localDir = Path.GetFullPath(path);
            LocalPathBox.Text = _localDir;

            var items = new List<LocalFileItem>();
            foreach (string dir in Directory.GetDirectories(_localDir).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase))
            {
                items.Add(new LocalFileItem
                {
                    Name = Path.GetFileName(dir),
                    FullPath = dir,
                    IsDirectory = true,
                    SizeDisplay = "Folder"
                });
            }

            foreach (string file in Directory.GetFiles(_localDir).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase))
            {
                var fi = new FileInfo(file);
                items.Add(new LocalFileItem
                {
                    Name = fi.Name,
                    FullPath = fi.FullName,
                    IsDirectory = false,
                    SizeDisplay = DialogHelper.FormatFileSize(fi.Length)
                });
            }

            LocalListView.ItemsSource = items;
        }
        catch (Exception ex)
        {
            TransferStatusText.Text = $"Local directory error: {ex.Message}";
        }
    }

    private async void ConnectToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_scpService.IsConnected)
        {
            await DisconnectAsync();
            return;
        }

        if (HostSelector.SelectedItem is not HostProfile host)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "SCP Transfer", "Please select a saved SSH host first (or add one on the Hosts page).");
            return;
        }

        await ConnectInternalAsync(host);
    }

    private async Task ConnectInternalAsync(HostProfile host, RuntimeCredentials? initialCreds = null)
    {
        if (_busy) return;
        _busy = true;
        ConnectButton.IsEnabled = false;
        StatusDot.Fill = new SolidColorBrush(Colors.Orange);
        StatusLabel.Text = "Connecting...";
        TransferStatusText.Text = $"Connecting to {host.EndpointDisplay}...";

        try
        {
            var factory = AppServices.Instance.ConnectionFactory;
            RuntimeCredentials? creds = initialCreds;
            bool needsPass = creds?.Password is null && factory.NeedsRuntimePassword(host);
            bool needsKeyPass = creds?.KeyPassphrase is null && factory.NeedsRuntimeKeyPassphrase(host);

            if (needsPass || needsKeyPass)
            {
                creds = await DialogHelper.PromptRuntimeCredentialsAsync(XamlRoot, host, needsPass, needsKeyPass);
                if (creds is null)
                {
                    StatusDot.Fill = new SolidColorBrush(Colors.Gray);
                    StatusLabel.Text = "Disconnected";
                    TransferStatusText.Text = "Connection cancelled.";
                    return;
                }
            }

            HostKeyApprovalCallback hostKeyCb = DialogHelper.CreateHostKeyCallback(DispatcherQueue, () => XamlRoot);
            _remoteDir = await _scpService.ConnectAsync(host, creds, hostKeyCb);

            StatusDot.Fill = new SolidColorBrush(Color.FromArgb(255, 63, 185, 80));
            StatusLabel.Text = "Connected";
            ConnectButton.Content = "Disconnect";
            RemoteHeaderTitle.Text = $"Remote — {host.Name}";
            RemoteModeBadge.Text = _scpService.IsSftpAvailable ? "Browse: SFTP" : "Browse: SSH ls fallback";
            UploadButton.IsEnabled = true;
            DownloadButton.IsEnabled = true;

            await RefreshRemoteDirectoryAsync(_remoteDir);
            TransferStatusText.Text = $"Connected to {host.EndpointDisplay}.";
        }
        catch (Exception ex)
        {
            StatusDot.Fill = new SolidColorBrush(Color.FromArgb(255, 248, 81, 73));
            StatusLabel.Text = "Error";
            TransferStatusText.Text = $"Connection failed: {ex.Message}";
            await DialogHelper.ShowMessageAsync(XamlRoot, "SCP Connection Failed", ex.Message);
        }
        finally
        {
            _busy = false;
            ConnectButton.IsEnabled = true;
        }
    }

    private async Task DisconnectAsync()
    {
        await _scpService.DisconnectAsync();
        StatusDot.Fill = new SolidColorBrush(Colors.Gray);
        StatusLabel.Text = "Disconnected";
        ConnectButton.Content = "Connect";
        RemoteHeaderTitle.Text = "Remote Server";
        RemoteModeBadge.Text = string.Empty;
        RemoteListView.ItemsSource = null;
        RemotePathBox.Text = string.Empty;
        UploadButton.IsEnabled = false;
        DownloadButton.IsEnabled = false;
        TransferStatusText.Text = "Disconnected.";
    }

    private async Task RefreshRemoteDirectoryAsync(string path)
    {
        if (!_scpService.IsConnected) return;
        try
        {
            IReadOnlyList<RemoteFileEntry> entries = await _scpService.ListRemoteDirectoryAsync(path);
            _remoteDir = _scpService.CurrentRemoteDirectory;
            RemotePathBox.Text = _remoteDir;
            RemoteListView.ItemsSource = entries.Select(e => new RemoteFileItem { Entry = e }).ToList();
        }
        catch (Exception ex)
        {
            TransferStatusText.Text = $"Failed to list remote directory: {ex.Message}";
        }
    }

    private TransferProtocol SelectedProtocol =>
        ProtocolSelector.SelectedIndex == 0 ? TransferProtocol.Scp : TransferProtocol.Sftp;

    private async void Upload_Click(object sender, RoutedEventArgs e)
    {
        if (!_scpService.IsConnected || _busy) return;

        List<LocalFileItem> selected = LocalListView.SelectedItems
            .OfType<LocalFileItem>()
            .ToList();

        if (selected.Count == 0)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Upload", "Select one or more local files or folders to upload.");
            return;
        }

        await UploadLocalItemsAsync(selected);
    }

    private async Task UploadLocalItemsAsync(IReadOnlyList<LocalFileItem> items)
    {
        if (!_scpService.IsConnected || _busy || items.Count == 0) return;

        _busy = true;
        UploadButton.IsEnabled = false;
        DownloadButton.IsEnabled = false;
        TransferProtocol proto = SelectedProtocol;

        try
        {
            var progress = new Progress<TransferProgress>(p =>
            {
                TransferProgressBar.Value = p.Percentage;
                TransferStatusText.Text = $"Uploading ({proto}): {p.FileName}";
                TransferDetailText.Text = $"{DialogHelper.FormatFileSize(p.BytesTransferred)} / {DialogHelper.FormatFileSize(p.TotalBytes)} ({p.Percentage:0}%)";
            });

            foreach (LocalFileItem item in items)
            {
                if (item.IsDirectory)
                {
                    await _scpService.UploadDirectoryAsync(item.FullPath, _remoteDir, proto, progress);
                }
                else
                {
                    await _scpService.UploadFileAsync(item.FullPath, _remoteDir, proto, progress);
                }
            }

            TransferStatusText.Text = $"Uploaded {items.Count} item(s) via {proto} to {_remoteDir}.";
            await RefreshRemoteDirectoryAsync(_remoteDir);
        }
        catch (Exception ex)
        {
            TransferStatusText.Text = $"Upload failed: {ex.Message}";
            await DialogHelper.ShowMessageAsync(XamlRoot, "Upload Failed", ex.Message);
        }
        finally
        {
            _busy = false;
            UploadButton.IsEnabled = _scpService.IsConnected;
            DownloadButton.IsEnabled = _scpService.IsConnected;
        }
    }

    private async void Download_Click(object sender, RoutedEventArgs e)
    {
        if (!_scpService.IsConnected || _busy) return;

        List<RemoteFileItem> selected = RemoteListView.SelectedItems
            .OfType<RemoteFileItem>()
            .ToList();

        if (selected.Count == 0)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Download", "Select one or more remote files or folders to download.");
            return;
        }

        await DownloadRemoteItemsAsync(selected);
    }

    private async Task DownloadRemoteItemsAsync(IReadOnlyList<RemoteFileItem> items)
    {
        if (!_scpService.IsConnected || _busy || items.Count == 0) return;

        _busy = true;
        UploadButton.IsEnabled = false;
        DownloadButton.IsEnabled = false;
        TransferProtocol proto = SelectedProtocol;

        try
        {
            var progress = new Progress<TransferProgress>(p =>
            {
                TransferProgressBar.Value = p.Percentage;
                TransferStatusText.Text = $"Downloading ({proto}): {p.FileName}";
                TransferDetailText.Text = $"{DialogHelper.FormatFileSize(p.BytesTransferred)} / {DialogHelper.FormatFileSize(p.TotalBytes)} ({p.Percentage:0}%)";
            });

            foreach (RemoteFileItem item in items)
            {
                if (item.Entry.IsDirectory)
                {
                    await _scpService.DownloadDirectoryAsync(item.Entry, _localDir, proto, progress);
                }
                else
                {
                    await _scpService.DownloadFileAsync(item.Entry, _localDir, proto, progress);
                }
            }

            TransferStatusText.Text = $"Downloaded {items.Count} item(s) via {proto} to {_localDir}.";
            LoadLocalDirectory(_localDir);
        }
        catch (Exception ex)
        {
            TransferStatusText.Text = $"Download failed: {ex.Message}";
            await DialogHelper.ShowMessageAsync(XamlRoot, "Download Failed", ex.Message);
        }
        finally
        {
            _busy = false;
            UploadButton.IsEnabled = _scpService.IsConnected;
            DownloadButton.IsEnabled = _scpService.IsConnected;
        }
    }

    // --- Drag and Drop Between Local & Remote Panes (plus Windows Explorer drops) ---

    private void LocalListView_DragItemsStarting(object sender, DragItemsStartingEventArgs e)
    {
        _draggedLocalItems = e.Items.OfType<LocalFileItem>().ToList();
        _draggedRemoteItems.Clear();

        if (_draggedLocalItems.Count == 0)
        {
            e.Cancel = true;
            return;
        }

        e.Data.RequestedOperation = DataPackageOperation.Copy;
        e.Data.Properties[DragSourceKey] = "local";
    }

    private void RemoteListView_DragItemsStarting(object sender, DragItemsStartingEventArgs e)
    {
        if (!_scpService.IsConnected)
        {
            e.Cancel = true;
            return;
        }

        _draggedRemoteItems = e.Items.OfType<RemoteFileItem>().ToList();
        _draggedLocalItems.Clear();

        if (_draggedRemoteItems.Count == 0)
        {
            e.Cancel = true;
            return;
        }

        e.Data.RequestedOperation = DataPackageOperation.Copy;
        e.Data.Properties[DragSourceKey] = "remote";
    }

    private void RemotePane_DragOver(object sender, DragEventArgs e)
    {
        e.Handled = true;
        if (!_scpService.IsConnected || _busy)
        {
            e.AcceptedOperation = DataPackageOperation.None;
            return;
        }

        bool isFromLocalPane =
            e.DataView.Properties.TryGetValue(DragSourceKey, out object? src) &&
            string.Equals(src as string, "local", StringComparison.Ordinal) &&
            _draggedLocalItems.Count > 0;

        bool isExternalStorage = !e.DataView.Properties.ContainsKey(DragSourceKey) &&
                                 e.DataView.Contains(StandardDataFormats.StorageItems);

        if (isFromLocalPane || isExternalStorage)
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = isFromLocalPane
                ? $"Upload {_draggedLocalItems.Count} item(s) via {SelectedProtocol}"
                : $"Upload via {SelectedProtocol}";
            e.DragUIOverride.IsCaptionVisible = true;
            e.DragUIOverride.IsGlyphVisible = true;
        }
        else
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    private async void RemotePane_Drop(object sender, DragEventArgs e)
    {
        e.Handled = true;
        if (!_scpService.IsConnected || _busy) return;

        DragOperationDeferral deferral = e.GetDeferral();
        try
        {
            if (e.DataView.Properties.TryGetValue(DragSourceKey, out object? src) &&
                string.Equals(src as string, "local", StringComparison.Ordinal) &&
                _draggedLocalItems.Count > 0)
            {
                List<LocalFileItem> toUpload = _draggedLocalItems.ToList();
                _draggedLocalItems.Clear();
                await UploadLocalItemsAsync(toUpload);
                return;
            }

            if (e.DataView.Contains(StandardDataFormats.StorageItems))
            {
                IReadOnlyList<IStorageItem> storageItems = await e.DataView.GetStorageItemsAsync();
                var externalItems = new List<LocalFileItem>();
                foreach (IStorageItem si in storageItems)
                {
                    if (string.IsNullOrWhiteSpace(si.Path)) continue;
                    bool isDir = si.IsOfType(StorageItemTypes.Folder);
                    externalItems.Add(new LocalFileItem
                    {
                        Name = si.Name,
                        FullPath = si.Path,
                        IsDirectory = isDir,
                        SizeDisplay = isDir ? "Folder" : string.Empty
                    });
                }

                if (externalItems.Count > 0)
                {
                    await UploadLocalItemsAsync(externalItems);
                }
            }
        }
        finally
        {
            deferral.Complete();
        }
    }

    private void LocalPane_DragOver(object sender, DragEventArgs e)
    {
        e.Handled = true;
        if (!_scpService.IsConnected || _busy)
        {
            e.AcceptedOperation = DataPackageOperation.None;
            return;
        }

        bool isFromRemotePane =
            e.DataView.Properties.TryGetValue(DragSourceKey, out object? src) &&
            string.Equals(src as string, "remote", StringComparison.Ordinal) &&
            _draggedRemoteItems.Count > 0;

        if (isFromRemotePane)
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = $"Download {_draggedRemoteItems.Count} item(s) via {SelectedProtocol}";
            e.DragUIOverride.IsCaptionVisible = true;
            e.DragUIOverride.IsGlyphVisible = true;
        }
        else
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    private async void LocalPane_Drop(object sender, DragEventArgs e)
    {
        e.Handled = true;
        if (!_scpService.IsConnected || _busy) return;

        DragOperationDeferral deferral = e.GetDeferral();
        try
        {
            if (e.DataView.Properties.TryGetValue(DragSourceKey, out object? src) &&
                string.Equals(src as string, "remote", StringComparison.Ordinal) &&
                _draggedRemoteItems.Count > 0)
            {
                List<RemoteFileItem> toDownload = _draggedRemoteItems.ToList();
                _draggedRemoteItems.Clear();
                await DownloadRemoteItemsAsync(toDownload);
            }
        }
        finally
        {
            deferral.Complete();
        }
    }

    // --- Local Pane Navigation ---

    private void DriveSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DriveSelector.SelectedItem is string drive && Directory.Exists(drive))
        {
            LoadLocalDirectory(drive);
        }
    }

    private void LocalPathBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            LoadLocalDirectory(LocalPathBox.Text.Trim());
        }
    }

    private void LocalUp_Click(object sender, RoutedEventArgs e)
    {
        DirectoryInfo? parent = Directory.GetParent(_localDir);
        if (parent is not null) LoadLocalDirectory(parent.FullName);
    }

    private void LocalHome_Click(object sender, RoutedEventArgs e) =>
        LoadLocalDirectory(ResolveDefaultLocalDirectory());

    private void LocalRefresh_Click(object sender, RoutedEventArgs e) =>
        LoadLocalDirectory(_localDir);

    private async void LocalNewFolder_Click(object sender, RoutedEventArgs e)
    {
        string? name = await PromptTextAsync("New Local Folder", "Folder name:");
        if (string.IsNullOrWhiteSpace(name)) return;

        try
        {
            Directory.CreateDirectory(Path.Combine(_localDir, name.Trim()));
            LoadLocalDirectory(_localDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Error", ex.Message);
        }
    }

    private void LocalListView_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if (LocalListView.SelectedItem is LocalFileItem { IsDirectory: true } folder)
        {
            LoadLocalDirectory(folder.FullPath);
        }
    }

    // --- Local Pane Right-Click Context Menu ---

    private void LocalListView_RightTapped(object sender, RightTappedRoutedEventArgs e)
    {
        e.Handled = true;
        LocalFileItem? clickedItem = (e.OriginalSource as FrameworkElement)?.DataContext as LocalFileItem;
        if (clickedItem is not null && !LocalListView.SelectedItems.Contains(clickedItem))
        {
            LocalListView.SelectedItems.Clear();
            LocalListView.SelectedItems.Add(clickedItem);
        }

        List<LocalFileItem> selected = LocalListView.SelectedItems.OfType<LocalFileItem>().ToList();
        var menu = new MenuFlyout();

        if (selected.Count == 1)
        {
            LocalFileItem single = selected[0];
            var openItem = new MenuFlyoutItem
            {
                Text = single.IsDirectory ? "Open Folder" : "Open",
                Icon = new FontIcon { Glyph = single.IsDirectory ? "\uE8B7" : "\uE8E5" }
            };
            openItem.Click += async (_, _) =>
            {
                if (single.IsDirectory)
                {
                    LoadLocalDirectory(single.FullPath);
                }
                else
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo(single.FullPath) { UseShellExecute = true });
                    }
                    catch (Exception ex)
                    {
                        await DialogHelper.ShowMessageAsync(XamlRoot, "Open File", ex.Message);
                    }
                }
            };
            menu.Items.Add(openItem);
        }

        if (selected.Count > 0)
        {
            var uploadItem = new MenuFlyoutItem
            {
                Text = selected.Count == 1
                    ? $"Upload to Remote ({SelectedProtocol})"
                    : $"Upload {selected.Count} items to Remote ({SelectedProtocol})",
                Icon = new FontIcon { Glyph = "\uE898" },
                IsEnabled = _scpService.IsConnected && !_busy
            };
            uploadItem.Click += async (_, _) => await UploadLocalItemsAsync(selected);
            menu.Items.Add(uploadItem);
            menu.Items.Add(new MenuFlyoutSeparator());
        }

        var newFolderItem = new MenuFlyoutItem
        {
            Text = "New Folder...",
            Icon = new FontIcon { Glyph = "\uE8F4" }
        };
        newFolderItem.Click += LocalNewFolder_Click;
        menu.Items.Add(newFolderItem);

        if (selected.Count == 1)
        {
            LocalFileItem target = selected[0];
            var renameItem = new MenuFlyoutItem
            {
                Text = "Rename...",
                Icon = new FontIcon { Glyph = "\uE8AC" }
            };
            renameItem.Click += async (_, _) => await RenameLocalItemAsync(target);
            menu.Items.Add(renameItem);
        }

        if (selected.Count > 0)
        {
            var deleteItem = new MenuFlyoutItem
            {
                Text = selected.Count == 1 ? "Delete" : $"Delete {selected.Count} items",
                Icon = new FontIcon { Glyph = "\uE74D" }
            };
            deleteItem.Click += async (_, _) => await DeleteLocalItemsAsync(selected);
            menu.Items.Add(deleteItem);
        }

        menu.Items.Add(new MenuFlyoutSeparator());

        var copyPathItem = new MenuFlyoutItem
        {
            Text = selected.Count > 1 ? "Copy Local Paths" : "Copy Local Path",
            Icon = new FontIcon { Glyph = "\uE8C8" }
        };
        copyPathItem.Click += (_, _) =>
        {
            string text = selected.Count > 0
                ? string.Join(Environment.NewLine, selected.Select(i => i.FullPath))
                : _localDir;
            DialogHelper.CopyToClipboard(text);
        };
        menu.Items.Add(copyPathItem);

        var revealItem = new MenuFlyoutItem
        {
            Text = "Reveal in File Explorer",
            Icon = new FontIcon { Glyph = "\uEC50" }
        };
        revealItem.Click += (_, _) =>
        {
            try
            {
                string args = selected.Count == 1
                    ? $"/select,\"{selected[0].FullPath}\""
                    : $"\"{_localDir}\"";
                Process.Start(new ProcessStartInfo("explorer.exe", args) { UseShellExecute = true });
            }
            catch
            {
                // Ignore shell launch errors
            }
        };
        menu.Items.Add(revealItem);

        var refreshItem = new MenuFlyoutItem
        {
            Text = "Refresh",
            Icon = new FontIcon { Glyph = "\uE72C" }
        };
        refreshItem.Click += LocalRefresh_Click;
        menu.Items.Add(refreshItem);

        menu.ShowAt(LocalListView, e.GetPosition(LocalListView));
    }

    private async Task RenameLocalItemAsync(LocalFileItem item)
    {
        string? newName = await PromptTextAsync("Rename Local Item", "New name:", item.Name);
        if (string.IsNullOrWhiteSpace(newName) || newName.Trim() == item.Name) return;

        try
        {
            string destination = Path.Combine(_localDir, newName.Trim());
            if (item.IsDirectory)
            {
                Directory.Move(item.FullPath, destination);
            }
            else
            {
                File.Move(item.FullPath, destination);
            }

            LoadLocalDirectory(_localDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Rename Failed", ex.Message);
        }
    }

    private async Task DeleteLocalItemsAsync(IReadOnlyList<LocalFileItem> items)
    {
        if (items.Count == 0) return;

        string prompt = items.Count == 1
            ? $"Permanently delete '{items[0].Name}' from your local computer?"
            : $"Permanently delete {items.Count} selected local items?";

        if (!await DialogHelper.ConfirmAsync(XamlRoot, "Delete Local Item(s)", prompt, "Delete"))
        {
            return;
        }

        try
        {
            foreach (LocalFileItem item in items)
            {
                if (item.IsDirectory)
                {
                    Directory.Delete(item.FullPath, recursive: true);
                }
                else
                {
                    File.Delete(item.FullPath);
                }
            }

            LoadLocalDirectory(_localDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Delete Failed", ex.Message);
        }
    }

    // --- Remote Pane Navigation ---

    private async void RemotePathBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && _scpService.IsConnected)
        {
            await RefreshRemoteDirectoryAsync(RemotePathBox.Text.Trim());
        }
    }

    private async void RemoteUp_Click(object sender, RoutedEventArgs e)
    {
        if (_scpService.IsConnected)
        {
            await RefreshRemoteDirectoryAsync(ScpTransferService.GetParentRemotePath(_remoteDir));
        }
    }

    private async void RemoteRefresh_Click(object sender, RoutedEventArgs e)
    {
        if (_scpService.IsConnected)
        {
            await RefreshRemoteDirectoryAsync(_remoteDir);
        }
    }

    private async void RemoteListView_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if (_scpService.IsConnected && RemoteListView.SelectedItem is RemoteFileItem { Entry.IsDirectory: true } folder)
        {
            await RefreshRemoteDirectoryAsync(folder.Entry.FullPath);
        }
    }

    // --- Remote Pane Right-Click Context Menu ---

    private void RemoteListView_RightTapped(object sender, RightTappedRoutedEventArgs e)
    {
        e.Handled = true;
        if (!_scpService.IsConnected)
        {
            return;
        }

        RemoteFileItem? clickedItem = (e.OriginalSource as FrameworkElement)?.DataContext as RemoteFileItem;
        if (clickedItem is not null && !RemoteListView.SelectedItems.Contains(clickedItem))
        {
            RemoteListView.SelectedItems.Clear();
            RemoteListView.SelectedItems.Add(clickedItem);
        }

        List<RemoteFileItem> selected = RemoteListView.SelectedItems.OfType<RemoteFileItem>().ToList();
        var menu = new MenuFlyout();

        if (selected.Count == 1 && selected[0].Entry.IsDirectory)
        {
            RemoteFileItem dir = selected[0];
            var openDirItem = new MenuFlyoutItem
            {
                Text = "Open Directory",
                Icon = new FontIcon { Glyph = "\uE8B7" }
            };
            openDirItem.Click += async (_, _) => await RefreshRemoteDirectoryAsync(dir.Entry.FullPath);
            menu.Items.Add(openDirItem);
        }

        if (selected.Count > 0)
        {
            var downloadItem = new MenuFlyoutItem
            {
                Text = selected.Count == 1
                    ? $"Download to Local ({SelectedProtocol})"
                    : $"Download {selected.Count} items to Local ({SelectedProtocol})",
                Icon = new FontIcon { Glyph = "\uE896" },
                IsEnabled = !_busy
            };
            downloadItem.Click += async (_, _) => await DownloadRemoteItemsAsync(selected);
            menu.Items.Add(downloadItem);
            menu.Items.Add(new MenuFlyoutSeparator());
        }

        var newFolderItem = new MenuFlyoutItem
        {
            Text = "New Remote Folder...",
            Icon = new FontIcon { Glyph = "\uE8F4" }
        };
        newFolderItem.Click += RemoteNewFolder_Click;
        menu.Items.Add(newFolderItem);

        if (selected.Count == 1)
        {
            RemoteFileItem single = selected[0];

            var renameItem = new MenuFlyoutItem
            {
                Text = "Rename...",
                Icon = new FontIcon { Glyph = "\uE8AC" }
            };
            renameItem.Click += RemoteRename_Click;
            menu.Items.Add(renameItem);

            var chmodItem = new MenuFlyoutItem
            {
                Text = "Change Permissions (chmod)...",
                Icon = new FontIcon { Glyph = "\uE72E" }
            };
            chmodItem.Click += async (_, _) => await ChangeRemotePermissionsDialogAsync(single);
            menu.Items.Add(chmodItem);
        }

        if (selected.Count > 0)
        {
            var deleteItem = new MenuFlyoutItem
            {
                Text = selected.Count == 1 ? "Delete" : $"Delete {selected.Count} items",
                Icon = new FontIcon { Glyph = "\uE74D" }
            };
            deleteItem.Click += RemoteDelete_Click;
            menu.Items.Add(deleteItem);
        }

        menu.Items.Add(new MenuFlyoutSeparator());

        var copyPathItem = new MenuFlyoutItem
        {
            Text = selected.Count > 1 ? "Copy Remote Paths" : "Copy Remote Path",
            Icon = new FontIcon { Glyph = "\uE8C8" }
        };
        copyPathItem.Click += (_, _) =>
        {
            string text = selected.Count > 0
                ? string.Join(Environment.NewLine, selected.Select(i => i.Entry.FullPath))
                : _remoteDir;
            DialogHelper.CopyToClipboard(text);
        };
        menu.Items.Add(copyPathItem);

        var refreshItem = new MenuFlyoutItem
        {
            Text = "Refresh",
            Icon = new FontIcon { Glyph = "\uE72C" }
        };
        refreshItem.Click += RemoteRefresh_Click;
        menu.Items.Add(refreshItem);

        menu.ShowAt(RemoteListView, e.GetPosition(RemoteListView));
    }

    private async Task ChangeRemotePermissionsDialogAsync(RemoteFileItem item)
    {
        if (!_scpService.IsConnected) return;
        string? mode = await PromptTextAsync(
            $"Change Permissions — {item.Name}",
            $"Current: {item.Permissions}. Enter octal mode (e.g. 644 or 755):",
            item.Entry.IsDirectory ? "755" : "644");

        if (string.IsNullOrWhiteSpace(mode)) return;

        try
        {
            await _scpService.ChangeRemotePermissionsAsync(item.Entry.FullPath, mode);
            await RefreshRemoteDirectoryAsync(_remoteDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Change Permissions Failed", ex.Message);
        }
    }

    private async void RemoteNewFolder_Click(object sender, RoutedEventArgs e)
    {
        if (!_scpService.IsConnected) return;
        string? name = await PromptTextAsync("New Remote Directory", "Directory name:");
        if (string.IsNullOrWhiteSpace(name)) return;

        try
        {
            string full = ScpTransferService.CombineRemotePath(_remoteDir, name.Trim());
            await _scpService.CreateRemoteDirectoryAsync(full);
            await RefreshRemoteDirectoryAsync(_remoteDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Error", ex.Message);
        }
    }

    private async void RemoteRename_Click(object sender, RoutedEventArgs e)
    {
        if (!_scpService.IsConnected) return;
        if (RemoteListView.SelectedItem is not RemoteFileItem item) return;

        string? newName = await PromptTextAsync("Rename Remote Item", "New name:", item.Name);
        if (string.IsNullOrWhiteSpace(newName) || newName.Trim() == item.Name) return;

        try
        {
            string target = ScpTransferService.CombineRemotePath(_remoteDir, newName.Trim());
            await _scpService.RenameRemoteEntryAsync(item.Entry.FullPath, target);
            await RefreshRemoteDirectoryAsync(_remoteDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Rename Failed", ex.Message);
        }
    }

    private async void RemoteDelete_Click(object sender, RoutedEventArgs e)
    {
        if (!_scpService.IsConnected) return;
        List<RemoteFileItem> selected = RemoteListView.SelectedItems.OfType<RemoteFileItem>().ToList();
        if (selected.Count == 0) return;

        bool confirm = await DialogHelper.ConfirmAsync(
            XamlRoot,
            "Delete Remote Item(s)",
            $"Permanently delete {selected.Count} item(s) on the remote server?",
            "Delete");

        if (!confirm) return;

        try
        {
            foreach (RemoteFileItem item in selected)
            {
                await _scpService.DeleteRemoteEntryAsync(item.Entry);
            }

            await RefreshRemoteDirectoryAsync(_remoteDir);
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Delete Failed", ex.Message);
        }
    }

    private async Task<string?> PromptTextAsync(string title, string label, string initialValue = "")
    {
        XamlRoot? root = DialogHelper.ResolveXamlRoot(XamlRoot);
        if (root is null) return null;

        var tb = new TextBox { Header = label, Text = initialValue };
        var dialog = new ContentDialog
        {
            XamlRoot = root,
            Title = title,
            Content = tb,
            PrimaryButtonText = "OK",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        return await dialog.ShowAsync() == ContentDialogResult.Primary ? tb.Text : null;
    }

    /// <summary>Disposes active SCP/SFTP/SSH connections during window shutdown.</summary>
    public async Task CleanupAsync()
    {
        await _scpService.DisposeAsync();
    }
}

