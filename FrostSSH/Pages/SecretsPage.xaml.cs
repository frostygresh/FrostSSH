using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using FrostSSH.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace FrostSSH.Pages;

/// <summary>
/// Encrypted vault management page for generating, importing, exporting, and deleting SSH key pairs
/// as well as managing DPAPI-encrypted reusable SSH passwords.
/// </summary>
public sealed partial class SecretsPage : Page
{
    /// <summary>Display projection for a stored SSH key entry.</summary>
    public sealed class KeyListItem
    {
        public Guid Id { get; init; }
        public required string Name { get; init; }
        public required string Algorithm { get; init; }
        public required string Fingerprint { get; init; }
        public required string Subtitle { get; init; }
        public Visibility PassphraseBadgeVisibility { get; init; }
    }

    /// <summary>Display projection for a stored password credential.</summary>
    public sealed class CredListItem
    {
        public Guid Id { get; init; }
        public required string Name { get; init; }
        public required string UsernameDisplay { get; init; }
        public required string Notes { get; init; }
    }

    public SecretsPage()
    {
        InitializeComponent();
        VaultStatusBar.Message = $"Secrets are encrypted to your Windows user profile and stored at: {AppServices.Instance.Vault.VaultFilePath}";
        Loaded += (_, _) => RefreshAll();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        RefreshAll();
    }

    private void RefreshAll()
    {
        var vault = AppServices.Instance.Vault;

        List<KeyListItem> keys = vault.GetSshKeys().Select(k => new KeyListItem
        {
            Id = k.Id,
            Name = k.Name,
            Algorithm = k.AlgorithmDisplay,
            Fingerprint = k.FingerprintSha256,
            Subtitle = string.IsNullOrWhiteSpace(k.Comment)
                ? $"Created {k.CreatedAt.LocalDateTime:g}"
                : $"Comment: {k.Comment}  •  Created {k.CreatedAt.LocalDateTime:g}",
            PassphraseBadgeVisibility = k.HasPassphrase ? Visibility.Visible : Visibility.Collapsed
        }).ToList();

        KeysListView.ItemsSource = keys;
        EmptyKeysPanel.Visibility = keys.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        List<CredListItem> creds = vault.GetCredentials().Select(c => new CredListItem
        {
            Id = c.Id,
            Name = c.Name,
            UsernameDisplay = string.IsNullOrWhiteSpace(c.Username) ? "Username: (host default)" : $"Username: {c.Username}",
            Notes = c.Notes
        }).ToList();

        CredentialsListView.ItemsSource = creds;
        EmptyCredsPanel.Visibility = creds.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    // --- SSH Key Generation ---

    private async void GenerateKey_Click(object sender, RoutedEventArgs e)
    {
        var nameBox = new TextBox { Header = "Key Name", PlaceholderText = "e.g. Homelab Ed25519", Text = $"id_ed25519_{DateTime.Now:yyyyMMdd}" };
        var algoCombo = new ComboBox
        {
            Header = "Algorithm",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[]
            {
                "Ed25519 (Recommended)",
                "RSA 2048-bit",
                "RSA 3072-bit",
                "RSA 4096-bit",
                "ECDSA NIST P-256",
                "ECDSA NIST P-384",
                "ECDSA NIST P-521"
            },
            SelectedIndex = 0
        };

        var commentBox = new TextBox
        {
            Header = "Comment",
            PlaceholderText = "user@hostname",
            Text = $"{Environment.UserName}@{Environment.MachineName}"
        };

        var passphraseBox = new PasswordBox
        {
            Header = "Optional Passphrase (encrypts OpenSSH private key)",
            PlaceholderText = "Leave blank for no passphrase"
        };

        var savePassphraseCheck = new CheckBox
        {
            Content = "Store passphrase encrypted inside FrostSSH DPAPI vault (for automatic unlock)",
            IsChecked = true
        };

        var exportCheck = new CheckBox
        {
            Content = "Also export private & .pub files to disk after generating",
            IsChecked = false
        };

        var panel = new StackPanel { Spacing = 10, MinWidth = 420 };
        panel.Children.Add(nameBox);
        panel.Children.Add(algoCombo);
        panel.Children.Add(commentBox);
        panel.Children.Add(passphraseBox);
        panel.Children.Add(savePassphraseCheck);
        panel.Children.Add(exportCheck);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Generate SSH Key Pair",
            Content = panel,
            PrimaryButtonText = "Generate",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        SshKeyAlgorithm algorithm = algoCombo.SelectedIndex switch
        {
            0 => SshKeyAlgorithm.Ed25519,
            1 => SshKeyAlgorithm.Rsa2048,
            2 => SshKeyAlgorithm.Rsa3072,
            3 => SshKeyAlgorithm.Rsa4096,
            4 => SshKeyAlgorithm.EcdsaP256,
            5 => SshKeyAlgorithm.EcdsaP384,
            6 => SshKeyAlgorithm.EcdsaP521,
            _ => SshKeyAlgorithm.Ed25519
        };

        string keyName = string.IsNullOrWhiteSpace(nameBox.Text) ? $"key_{DateTime.Now:yyyyMMddHHmm}" : nameBox.Text.Trim();
        string comment = commentBox.Text.Trim();
        string? passphrase = string.IsNullOrEmpty(passphraseBox.Password) ? null : passphraseBox.Password;

        try
        {
            GeneratedSshKeyPair generated = await Task.Run(() =>
                AppServices.Instance.KeyGenerator.Generate(algorithm, comment, passphrase));

            string? storedPassphrase = (passphrase is not null && savePassphraseCheck.IsChecked == true)
                ? passphrase
                : null;

            StoredSshKey saved = await AppServices.Instance.Vault.SaveSshKeyAsync(
                keyName,
                generated.AlgorithmDisplay,
                generated.PublicKeyOpenSsh,
                generated.FingerprintSha256,
                generated.Comment,
                generated.PrivateKeyOpenSsh,
                storedPassphrase,
                generated.HasPassphrase);

            RefreshAll();

            if (exportCheck.IsChecked == true)
            {
                await ExportKeyPairToDiskAsync(saved.Name, generated.PrivateKeyOpenSsh, generated.PublicKeyOpenSsh);
            }

            DialogHelper.CopyToClipboard(generated.PublicKeyOpenSsh);
            await DialogHelper.ShowMessageAsync(
                XamlRoot,
                "SSH Key Pair Created",
                $"Generated {generated.AlgorithmDisplay} key '{saved.Name}'.\n\nFingerprint:\n{generated.FingerprintSha256}\n\nThe public key has been copied to your clipboard so you can paste it into ~/.ssh/authorized_keys.");
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Key Generation Failed", ex.Message);
        }
    }

    // --- Import Existing SSH Key ---

    private async void ImportKey_Click(object sender, RoutedEventArgs e)
    {
        var nameBox = new TextBox { Header = "Key Name", PlaceholderText = "e.g. Work Laptop Key" };
        var privateKeyBox = new TextBox
        {
            Header = "Private Key (OpenSSH or PEM format)",
            PlaceholderText = "Paste private key or click 'Load from File...'",
            AcceptsReturn = true,
            Height = 140,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11
        };

        var browseBtn = new Button { Content = "Load Private Key from File..." };
        browseBtn.Click += async (_, _) =>
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            if (AppServices.Instance.MainWindow is not null)
            {
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(AppServices.Instance.MainWindow));
            }

            StorageFile? file = await picker.PickSingleFileAsync();
            if (file is not null)
            {
                privateKeyBox.Text = await FileIO.ReadTextAsync(file);
                if (string.IsNullOrWhiteSpace(nameBox.Text))
                {
                    nameBox.Text = Path.GetFileNameWithoutExtension(file.Name);
                }
            }
        };

        var passphraseBox = new PasswordBox
        {
            Header = "Passphrase (if private key is encrypted)",
            PlaceholderText = "Optional"
        };

        var savePassphraseCheck = new CheckBox
        {
            Content = "Store passphrase encrypted inside FrostSSH vault",
            IsChecked = true
        };

        var panel = new StackPanel { Spacing = 10, MinWidth = 440 };
        panel.Children.Add(nameBox);
        panel.Children.Add(browseBtn);
        panel.Children.Add(privateKeyBox);
        panel.Children.Add(passphraseBox);
        panel.Children.Add(savePassphraseCheck);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Import SSH Private Key",
            Content = panel,
            PrimaryButtonText = "Import",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        string pem = privateKeyBox.Text.Trim();
        string? passphrase = string.IsNullOrEmpty(passphraseBox.Password) ? null : passphraseBox.Password;
        if (string.IsNullOrWhiteSpace(pem))
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Import Key", "Please paste or load a private key.");
            return;
        }

        try
        {
            ImportedSshKeyInfo info = AppServices.Instance.KeyGenerator.InspectAndValidatePrivateKey(pem, passphrase);
            string keyName = string.IsNullOrWhiteSpace(nameBox.Text) ? $"Imported {info.AlgorithmDisplay}" : nameBox.Text.Trim();

            await AppServices.Instance.Vault.SaveSshKeyAsync(
                keyName,
                info.AlgorithmDisplay,
                info.PublicKeyOpenSsh,
                info.FingerprintSha256,
                comment: "Imported key",
                pem,
                (passphrase is not null && savePassphraseCheck.IsChecked == true) ? passphrase : null,
                info.HasPassphrase);

            RefreshAll();
        }
        catch (Exception ex)
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Invalid Private Key", $"Could not parse private key: {ex.Message}");
        }
    }

    private void CopyPublicKey_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            StoredSshKey? key = AppServices.Instance.Vault.GetSshKey(id);
            if (key is not null)
            {
                DialogHelper.CopyToClipboard(key.PublicKeyOpenSsh);
            }
        }
    }

    private async void ExportKey_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            StoredSshKey? key = AppServices.Instance.Vault.GetSshKey(id);
            if (key is null) return;

            var (privatePem, _) = AppServices.Instance.Vault.RevealSshKey(id);
            await ExportKeyPairToDiskAsync(key.Name, privatePem, key.PublicKeyOpenSsh);
        }
    }

    private async Task ExportKeyPairToDiskAsync(string suggestedName, string privateKeyPem, string publicKeyOpenSsh)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        if (AppServices.Instance.MainWindow is not null)
        {
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(AppServices.Instance.MainWindow));
        }

        StorageFolder? folder = await picker.PickSingleFolderAsync();
        if (folder is null) return;

        string safeName = string.Concat(suggestedName.Split(Path.GetInvalidFileNameChars())).Replace(' ', '_');
        if (string.IsNullOrWhiteSpace(safeName)) safeName = "frostssh_key";

        string privPath = Path.Combine(folder.Path, safeName);
        string pubPath = privPath + ".pub";

        await File.WriteAllTextAsync(privPath, privateKeyPem);
        await File.WriteAllTextAsync(pubPath, publicKeyOpenSsh + "\n");

        await DialogHelper.ShowMessageAsync(
            XamlRoot,
            "Key Pair Exported",
            $"Saved private key to:\n{privPath}\n\nSaved public key to:\n{pubPath}");
    }

    private async void DeleteKey_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            StoredSshKey? key = AppServices.Instance.Vault.GetSshKey(id);
            if (key is null) return;

            if (await DialogHelper.ConfirmAsync(XamlRoot, "Delete SSH Key", $"Permanently delete SSH key '{key.Name}' from the vault?", "Delete"))
            {
                await AppServices.Instance.Vault.DeleteSshKeyAsync(id);
                RefreshAll();
            }
        }
    }

    // --- Passwords / Credentials CRUD ---

    private async void AddCredential_Click(object sender, RoutedEventArgs e) =>
        await ShowCredentialDialogAsync(existing: null);

    private async void EditCredential_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            StoredCredential? cred = AppServices.Instance.Vault.GetCredential(id);
            if (cred is not null)
            {
                await ShowCredentialDialogAsync(cred);
            }
        }
    }

    private async Task ShowCredentialDialogAsync(StoredCredential? existing)
    {
        var nameBox = new TextBox { Header = "Credential Name", PlaceholderText = "e.g. Homelab Admin", Text = existing?.Name ?? string.Empty };
        var userBox = new TextBox { Header = "Default Username (optional)", PlaceholderText = "root", Text = existing?.Username ?? string.Empty };
        var passBox = new PasswordBox
        {
            Header = existing is null ? "Password" : "New Password (leave blank to keep existing)",
            PlaceholderText = "Enter password"
        };
        var notesBox = new TextBox { Header = "Notes", PlaceholderText = "Optional description", Text = existing?.Notes ?? string.Empty };

        var panel = new StackPanel { Spacing = 10, MinWidth = 380 };
        panel.Children.Add(nameBox);
        panel.Children.Add(userBox);
        panel.Children.Add(passBox);
        panel.Children.Add(notesBox);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = existing is null ? "Add Stored Password" : $"Edit Credential — {existing.Name}",
            Content = panel,
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(nameBox.Text))
        {
            await DialogHelper.ShowMessageAsync(XamlRoot, "Validation Error", "Credential name is required.");
            return;
        }

        string? newPass = existing is null
            ? passBox.Password
            : (string.IsNullOrEmpty(passBox.Password) ? null : passBox.Password);

        await AppServices.Instance.Vault.SaveCredentialAsync(
            existing?.Id,
            nameBox.Text.Trim(),
            userBox.Text.Trim(),
            newPass,
            notesBox.Text);

        RefreshAll();
    }

    private void CopyPassword_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            string plain = AppServices.Instance.Vault.RevealCredentialPassword(id);
            DialogHelper.CopyToClipboard(plain);
        }
    }

    private async void DeleteCredential_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id })
        {
            StoredCredential? cred = AppServices.Instance.Vault.GetCredential(id);
            if (cred is null) return;

            if (await DialogHelper.ConfirmAsync(XamlRoot, "Delete Password", $"Delete stored password '{cred.Name}'?", "Delete"))
            {
                await AppServices.Instance.Vault.DeleteCredentialAsync(id);
                RefreshAll();
            }
        }
    }
}

